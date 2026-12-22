//! HTTP over the mesh, for anyone on it.
//!
//! Every peer is a stranger, so everything a peer can make this service do
//! has a bound: how many connections at once in all and from one address,
//! how long its header may take and how large it may be, how long the
//! whole request may take, how long a connection may last, how large its
//! body may be. When every place is taken, a connection that is only
//! waiting, and has sent nothing for a while, makes room for a newcomer.
//! A request names this exit in its `Host` header or is refused: a page on
//! some other site must not be able to read what this one says to a
//! browser on the mesh. A request that changes something comes from this
//! exit's own page (its `Origin`), or is JSON, which a page elsewhere
//! cannot send here without asking first, and is not let.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{self, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio::time::Instant;

use crate::carrier::Room;
use crate::config::Config;
use crate::invoices;
use crate::orders::{self, Desk, Kind};
use crate::store::{BOLT11, CASHU, ONCHAIN, Store, fits_room};
use crate::sync::{Seats, unix_now};
use crate::terms::{self, Exit, YourPackage};

/// How much a peer may have of this service.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Connections at once, in all and from one address.
    pub connections: usize,
    pub per_peer: usize,
    /// The time a request's header has to arrive, and the whole request,
    /// body and all: both counted from when it is waited for, as the
    /// connection is made or the answer before it given. The first is how
    /// long a connection that says nothing is kept, after an answer too.
    /// Then a connection's whole life.
    pub header_time: Duration,
    pub request_time: Duration,
    pub lifetime: Duration,
    /// How long a connection is let be, from when it was made or its last
    /// answer written, before one that has sent nothing in that time
    /// counts as only waiting: its request may be on its way.
    pub settle_time: Duration,
    /// The most a request's header may be, in bytes, and its body.
    pub header_bytes: usize,
    pub body_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            connections: 64,
            per_peer: 8,
            header_time: Duration::from_secs(5),
            request_time: Duration::from_secs(15),
            lifetime: Duration::from_secs(60),
            settle_time: Duration::from_secs(1),
            header_bytes: 16 * 1024,
            // A token of many proofs, as a form sends it.
            body_bytes: 32 * 1024,
        }
    }
}

/// What every request is answered from.
pub struct Site {
    pub config: Config,
    pub exit: Exit,
    /// The `Host` headers this exit answers to, in small letters.
    pub hosts: Vec<String>,
    /// The one `Origin` a form may come from: this exit's page.
    pub origin: String,
    pub store: Arc<Store>,
    pub seats: Seats,
    /// Told when a package changed, so that the daemon is told at once.
    pub changed: Arc<Notify>,
    /// Where tokens are taken, on an exit that names a mint.
    pub desk: Option<Arc<Desk>>,
}

impl Site {
    pub fn new(config: Config, exit: Exit, store: Arc<Store>, seats: Seats, changed: Arc<Notify>) -> Site {
        // The exit's name, and nothing else: its fips address is reached
        // only by way of that name, which a browser then sends.
        let name = format!("{}.fips:{}", exit.npub, config.port).to_ascii_lowercase();
        let origin = format!("http://{name}");
        Site { config, exit, hosts: vec![name], origin, store, seats, changed, desk: None }
    }

    /// The ways of paying that work now: a token of a mint that is
    /// reached; an invoice where one of those gives any; and bitcoin on
    /// the chain where one takes that. Under a [`Room`], a token alone.
    pub fn methods(&self) -> Vec<String> {
        let Some(desk) = self.desk.as_ref().filter(|desk| desk.wallets.ready()) else { return Vec::new() };
        // Paused, nothing is sold: a client buys nothing while none is said.
        if self.store.paused().ok().flatten().is_some() {
            return Vec::new();
        }
        let mut ways = vec![CASHU.to_string()];
        // A token pays at once. An invoice or an address can be paid long
        // after it is given, and a channel lives two hours at the least:
        // either could end past the carrier's end.
        if self.room().is_some() {
            return ways;
        }
        if desk.wallets.invoicing() {
            ways.push(BOLT11.to_string());
        }
        if desk.wallets.chaining() {
            ways.push(ONCHAIN.to_string());
        }
        #[cfg(feature = "channels")]
        if crate::channels::terms(self).is_some() {
            ways.push("channel".to_string());
        }
        ways
    }

    /// What the carrier can still take on, where that is bounded: on an
    /// exit that sells.
    pub fn room(&self) -> Option<Room> {
        self.desk.as_ref().and_then(|desk| desk.room())
    }

    /// What is offered at `now`: every package of the config; under a
    /// [`Room`], those that end by its end though granted [`SALE_MARGIN`](crate::carrier::SALE_MARGIN)
    /// from now, and whose bytes fit in it with all that is owed
    /// ([`Store::owed`]). Nothing, where what is owed cannot be read.
    pub fn offered(&self, now: u64) -> Vec<fips_exit_proto::Package> {
        self.offered_to(now, None)
    }

    /// The same, for adding to `target` where it is given: under a room,
    /// by that package's end and with what is left of it ([`fits_room`]).
    pub fn offered_to(&self, now: u64, target: Option<&crate::store::Package>) -> Vec<fips_exit_proto::Package> {
        let Some(room) = self.room() else { return self.config.packages.clone() };
        let Ok(owed) = self.store.owed(now) else { return Vec::new() };
        let fits = |offer: &&fips_exit_proto::Package| fits_room(room, owed, offer.bytes, offer.term, target, now);
        self.config.packages.iter().filter(fits).cloned().collect()
    }

    /// The package `caller` is in, as the caller may see it.
    fn package_of(&self, caller: Ipv6Addr) -> Option<YourPackage> {
        let package = self.store.package_of(caller).ok().flatten()?;
        let seat = self.seats.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).get(&caller).cloned();
        Some(YourPackage {
            id: package.id.clone(),
            standing: package.standing(unix_now()).word().to_string(),
            bytes_left: package.left(),
            until: (package.until != 0).then_some(package.until),
            members: package.members.len(),
            ipv4: seat.as_deref() != Some("no4"),
        })
    }
}

/// Is `peer` someone this service talks to: a node of the mesh? It listens
/// on the mesh address only, so nobody else should be here; this is said
/// again rather than trusted to the address it is bound to.
pub fn on_the_mesh(peer: IpAddr) -> bool {
    matches!(peer, IpAddr::V6(addr) if addr.octets()[0] == 0xfd)
}

pub fn answer(status: StatusCode, kind: &'static str, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    // Not "no-referrer": with it a browser sends `Origin: null` on a form,
    // and the page's own forms could not be told from anyone's.
    headers.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    response
}

fn plain(status: StatusCode, text: &str) -> Response<Full<Bytes>> {
    answer(status, "text/plain; charset=utf-8", format!("{text}\n"))
}

/// The media type of a request's body, without its parameters, in small
/// letters.
fn media_type<B>(request: &Request<B>) -> String {
    let named = request.headers().get(header::CONTENT_TYPE).and_then(|kind| kind.to_str().ok()).unwrap_or("");
    named.split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

/// Did the request come from this exit's own page? A browser says where a
/// request it sends comes from: `Origin`, which some browsers make `null`,
/// and `Sec-Fetch-Site`, which no page can set. One of them must say this
/// page, and neither may say another; one that says nothing is not
/// believed to come from here.
fn from_this_page<B>(site: &Site, request: &Request<B>) -> bool {
    let said = |name: &str| request.headers().get(name).and_then(|value| value.to_str().ok());
    let (origin, fetch_site) = (said("origin"), said("sec-fetch-site"));
    let origin_ours = origin.is_some_and(|origin| origin.eq_ignore_ascii_case(&site.origin));
    let origin_hidden = origin.is_none_or(|origin| origin == "null");
    match fetch_site {
        Some("same-origin") => origin_ours || origin_hidden,
        Some(_) => false,
        None => origin_ours,
    }
}

/// Not from another site: a JSON request may come from a program, which
/// says no origin, or from this page; not from a page elsewhere.
fn not_from_elsewhere<B>(site: &Site, request: &Request<B>) -> bool {
    let said = |name: &str| request.headers().get(name).and_then(|value| value.to_str().ok());
    said("origin").is_none_or(|origin| origin.eq_ignore_ascii_case(&site.origin))
        && said("sec-fetch-site").is_none_or(|site| site == "same-origin" || site == "none")
}

/// What a request comes to: an answer, or a purchase, which takes asking a
/// mint and is answered by [`orders::respond`].
pub enum Answer {
    Now(Response<Full<Bytes>>),
    Buy(orders::Asked, Kind),
    /// Something asked of a payment channel, answered by
    /// [`crate::channels::respond`].
    #[cfg(feature = "channels")]
    Channel(serde_json::Value),
}

/// One request, from `peer`, with its body: its answer, when that needs
/// nothing asked of anyone else.
#[cfg(test)]
pub fn respond<B>(site: &Site, peer: Ipv6Addr, request: &Request<B>, body: &[u8]) -> Response<Full<Bytes>> {
    match route(site, peer, request, body) {
        Answer::Now(response) => response,
        Answer::Buy(..) => plain(StatusCode::NOT_IMPLEMENTED, "a purchase: orders::respond answers it"),
        #[cfg(feature = "channels")]
        Answer::Channel(_) => plain(StatusCode::NOT_IMPLEMENTED, "a channel: channels::respond answers it"),
    }
}

/// One request, from `peer`, with its body.
pub fn route<B>(site: &Site, peer: Ipv6Addr, request: &Request<B>, body: &[u8]) -> Answer {
    let host = request.headers().get(header::HOST).and_then(|host| host.to_str().ok()).map(str::to_ascii_lowercase);
    match host {
        Some(host) if site.hosts.contains(&host) => {}
        _ => return Answer::Now(plain(StatusCode::MISDIRECTED_REQUEST, "not this exit's name")),
    }
    let path = request.uri().path();
    let method = request.method();
    let reading = method == Method::GET || method == Method::HEAD;
    let terms = || {
        let offers = site.offered(unix_now());
        let terms = terms::terms(&site.config, &offers, &site.exit, peer, site.package_of(peer), site.methods());
        let terms = terms::Terms { tokens: crate::tokens::terms(site, crate::sync::unix_now()), ..terms };
        // Change is given where a token is taken, at a mint that proves its
        // signatures.
        let gives_change = site
            .desk
            .as_ref()
            .is_some_and(|desk| desk.wallets.mints.iter().any(|mint| mint.ready() && mint.gives_change()));
        let terms = terms::Terms { change: terms.change && gives_change, ..terms };
        let terms = terms::Terms { paused: site.store.paused().ok().flatten().is_some(), ..terms };
        #[cfg(feature = "channels")]
        let terms = terms::Terms { channel: crate::channels::terms(site), ..terms };
        terms
    };
    // A payment channel, in a build that takes them: JSON only, and a
    // change only from a program or this exit's own page.
    #[cfg(feature = "channels")]
    if path == "/v1/channel" || path.starts_with("/v1/channel/") {
        let json_from_here = media_type(request) == "application/json" && not_from_elsewhere(site, request);
        return crate::channels::route(site, peer, request, json_from_here, body);
    }
    let refused = |allow: &'static str| {
        let mut refused = plain(StatusCode::METHOD_NOT_ALLOWED, &format!("only {allow} here"));
        refused.headers_mut().insert(header::ALLOW, HeaderValue::from_static(allow));
        refused
    };
    // An order, by its name: what became of it, and a key for what it made.
    let of_an_order = [("/v1/orders/", Kind::Json), ("/order/", Kind::Form)]
        .into_iter()
        .find_map(|(under, kind)| Some((path.strip_prefix(under)?, kind)));
    if let Some((rest, kind)) = of_an_order {
        return Answer::Now(match (rest.strip_suffix("/key"), kind) {
            (None, _) if !reading => refused("GET, HEAD"),
            (None, kind) => invoices::read(site, peer, rest, kind),
            (Some(_), _) if method != Method::POST => refused("POST"),
            (Some(_), Kind::Json) if media_type(request) != "application/json" => {
                plain(StatusCode::UNSUPPORTED_MEDIA_TYPE, "JSON, as application/json")
            }
            (Some(_), Kind::Json) if !not_from_elsewhere(site, request) => {
                plain(StatusCode::FORBIDDEN, "not from another site")
            }
            (Some(_), Kind::Form) if media_type(request) != "application/x-www-form-urlencoded" => {
                plain(StatusCode::UNSUPPORTED_MEDIA_TYPE, "a form")
            }
            (Some(_), Kind::Form) if !from_this_page(site, request) => {
                plain(StatusCode::FORBIDDEN, "only from this exit's page")
            }
            (Some(id), kind) => invoices::key(site, peer, id, kind),
        });
    }
    // A HEAD is answered as a GET; hyper sends the head of it and not the body.
    // The keys of its mints, for a buyer whose wallet has not seen the ones
    // they sign with now: what it makes its change with.
    if path == "/v1/mints/keys" {
        return Answer::Now(if reading { orders::mint_keys(site) } else { refused("GET, HEAD") });
    }
    Answer::Now(match path {
        "/v1/terms" | "/" | "/style.css" if !reading => refused("GET, HEAD"),
        "/v1/terms" => match serde_json::to_vec(&terms()) {
            Ok(json) => answer(StatusCode::OK, "application/json", json),
            Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR, "the terms could not be written"),
        },
        "/" => answer(StatusCode::OK, "text/html; charset=utf-8", terms::page(&terms())),
        "/style.css" => answer(StatusCode::OK, "text/css; charset=utf-8", terms::STYLE),
        "/v1/package"
        | "/v1/package/members"
        | "/v1/leave"
        | "/package"
        | "/package/members"
        | "/leave"
        | "/v1/orders"
        | "/buy"
            if method != Method::POST =>
        {
            refused("POST")
        }
        // A purchase: the same two ways in, and then the mint is asked.
        "/v1/orders" => {
            if media_type(request) != "application/json" {
                plain(StatusCode::UNSUPPORTED_MEDIA_TYPE, "JSON, as application/json")
            } else if !not_from_elsewhere(site, request) {
                plain(StatusCode::FORBIDDEN, "not from another site")
            } else {
                match orders::asked_json(body) {
                    Ok(asked) => return Answer::Buy(asked, Kind::Json),
                    Err(fault) => orders::refuse(Kind::Json, &fault),
                }
            }
        }
        "/buy" => {
            if media_type(request) != "application/x-www-form-urlencoded" {
                plain(StatusCode::UNSUPPORTED_MEDIA_TYPE, "a form")
            } else if !from_this_page(site, request) {
                plain(StatusCode::FORBIDDEN, "only from this exit's page")
            } else {
                return Answer::Buy(orders::asked_form(body), Kind::Form);
            }
        }
        "/v1/package" | "/v1/package/members" | "/v1/leave" => {
            if media_type(request) != "application/json" {
                plain(StatusCode::UNSUPPORTED_MEDIA_TYPE, "JSON, as application/json")
            } else if !not_from_elsewhere(site, request) {
                plain(StatusCode::FORBIDDEN, "not from another site")
            } else {
                crate::manage::as_json(site, peer, path, body)
            }
        }
        "/package" | "/package/members" | "/leave" => {
            if media_type(request) != "application/x-www-form-urlencoded" {
                plain(StatusCode::UNSUPPORTED_MEDIA_TYPE, "a form")
            } else if !from_this_page(site, request) {
                plain(StatusCode::FORBIDDEN, "only from this exit's page")
            } else {
                crate::manage::as_form(site, peer, path, body)
            }
        }
        _ => plain(StatusCode::NOT_FOUND, "nothing here"),
    })
}

/// A request's body: at most `most` bytes, within `time`. None for one that
/// is larger or slower.
async fn body_of(body: Incoming, most: usize, time: Duration) -> Option<Bytes> {
    let collected = tokio::time::timeout(time, Limited::new(body, most).collect()).await.ok()?.ok()?;
    Some(collected.to_bytes())
}

/// How long a newcomer waits for the room a connection that was asked to
/// go leaves: it goes at once, and only has to be run.
const ROOM_TIME: Duration = Duration::from_millis(500);

/// The connections open now: when every place is taken, the one that has
/// waited longest for a request, and has sent nothing for its settle time
/// since it was made or its last answer was written, is asked to go. hyper
/// closes such a connection at once when asked to (its
/// `graceful_shutdown`), and one in the middle of a request, or of its
/// answer, only when that is over. A request that hyper has read, or that
/// came while the answer before it was given, makes its connection heard;
/// and one that is just made, or just answered, is let be for its settle
/// time, in which hyper reads what is on its way. What is in the middle of
/// a request is held to its time instead.
#[derive(Default)]
struct Open {
    next: u64,
    all: HashMap<u64, Held>,
}

/// An open connection, as [`Open`] knows it.
struct Held {
    /// Since when it waits for a request: since it was made, or its last
    /// answer was written.
    since: Instant,
    /// One of its requests is being answered, until its answer is written.
    answering: bool,
    /// Something has come of a request that is not answered yet: since it
    /// was made, or since the last request's body was read whole.
    heard: Arc<AtomicBool>,
    /// Told when it is to go.
    leave: Arc<Notify>,
    leaving: bool,
}

impl Open {
    /// Ask the connection that has waited longest, and heard nothing for
    /// at least `settle` of that, to go. Whether there was one.
    fn make_room(open: &Mutex<Open>, settle: Duration) -> bool {
        let mut open = open.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let quiet = open
            .all
            .values_mut()
            .filter(|held| !held.answering && !held.leaving && !held.heard.load(Ordering::Relaxed))
            .filter(|held| held.since.elapsed() >= settle)
            .min_by_key(|held| held.since);
        let Some(held) = quiet else { return false };
        held.leaving = true;
        held.leave.notify_one();
        true
    }
}

/// A connection's place in [`Open`], taken out when it is dropped.
struct Entry {
    open: Arc<Mutex<Open>>,
    id: u64,
}

impl Entry {
    fn new(open: &Arc<Mutex<Open>>, heard: Arc<AtomicBool>, leave: Arc<Notify>) -> Entry {
        let mut all = open.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let id = all.next;
        all.next += 1;
        all.all.insert(id, Held { since: Instant::now(), answering: false, heard, leave, leaving: false });
        Entry { open: open.clone(), id }
    }

    /// A request is answered now. Since when it was waited for.
    fn answering(&self) -> Instant {
        let mut open = self.open.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(held) = open.all.get_mut(&self.id) else { return Instant::now() };
        held.answering = true;
        held.since
    }

    /// The request's body is read whole: what came so far was this
    /// request. What comes from now on is another's.
    fn read_whole(&self) {
        let open = self.open.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(held) = open.all.get(&self.id) {
            held.heard.store(false, Ordering::Relaxed);
        }
    }

    /// Its answer is written (hyper is done with its body): the next
    /// request is waited for.
    fn answered(&self) {
        let mut open = self.open.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(held) = open.all.get_mut(&self.id) {
            held.answering = false;
            held.since = Instant::now();
        }
    }
}

/// An answer's body, which tells its connection's [`Entry`] when hyper is
/// done with it: the answer is written then.
struct Answering<B> {
    body: B,
    entry: Arc<Entry>,
}

impl<B: Body + Unpin> Body for Answering<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        Pin::new(&mut self.get_mut().body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl<B> Drop for Answering<B> {
    fn drop(&mut self) {
        self.entry.answered();
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.open.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).all.remove(&self.id);
    }
}

/// A connection's stream, which notes when something comes from the peer.
struct Heard<S> {
    stream: S,
    heard: Arc<AtomicBool>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Heard<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.stream).poll_read(cx, buf);
        if buf.filled().len() > before {
            this.heard.store(true, Ordering::Relaxed);
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Heard<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// A place among the connections of one peer, given back when it is dropped.
struct PeerPlace {
    peers: Arc<Mutex<HashMap<IpAddr, usize>>>,
    peer: IpAddr,
}

impl PeerPlace {
    fn take(peers: &Arc<Mutex<HashMap<IpAddr, usize>>>, peer: IpAddr, most: usize) -> Option<PeerPlace> {
        let mut count = peers.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let its = count.entry(peer).or_insert(0);
        if *its >= most {
            return None;
        }
        *its += 1;
        Some(PeerPlace { peers: peers.clone(), peer })
    }
}

impl Drop for PeerPlace {
    fn drop(&mut self) {
        let mut count = self.peers.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(its) = count.get_mut(&self.peer) {
            *its -= 1;
            if *its == 0 {
                count.remove(&self.peer);
            }
        }
    }
}

/// The connections of one service, and what each peer may have of them
/// ([`Limits`]): taken one at a time, from wherever they come.
pub struct Server {
    site: Arc<Site>,
    limits: Limits,
    all: Arc<Semaphore>,
    peers: Arc<Mutex<HashMap<IpAddr, usize>>>,
    open: Arc<Mutex<Open>>,
}

impl Server {
    pub fn new(site: Arc<Site>, limits: Limits) -> Server {
        Server {
            site,
            limits,
            all: Arc::new(Semaphore::new(limits.connections)),
            peers: Arc::default(),
            open: Arc::default(),
        }
    }

    /// Serve `stream`, a connection from `peer`, as the limits let it:
    /// answered on a task of its own, or dropped. The peer is whom the
    /// connection comes from, as the mesh vouches for it: a caller is known
    /// by nothing else.
    pub async fn connection<S>(&self, stream: S, peer: IpAddr)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let limits = self.limits;
        let Some(peer_place) = PeerPlace::take(&self.peers, peer, limits.per_peer) else { return };
        let place = match self.all.clone().try_acquire_owned() {
            Ok(place) => place,
            Err(_) if Open::make_room(&self.open, limits.settle_time) => {
                match tokio::time::timeout(ROOM_TIME, self.all.clone().acquire_owned()).await {
                    Ok(Ok(place)) => place,
                    _ => return,
                }
            }
            Err(_) => return,
        };
        let mesh_peer = match peer {
            IpAddr::V6(addr) => addr,
            IpAddr::V4(addr) => addr.to_ipv6_mapped(),
        };
        let site = self.site.clone();
        let (heard, leave) = (Arc::new(AtomicBool::new(false)), Arc::new(Notify::new()));
        let entry = Arc::new(Entry::new(&self.open, heard.clone(), leave.clone()));
        tokio::spawn(async move {
            let _places = (place, peer_place);
            let ends = Instant::now() + limits.lifetime;
            // What takes long is answered before the connection's life is
            // over, with a little left to send the answer in.
            let until = Instant::now() + limits.lifetime.saturating_sub(Duration::from_secs(3));
            let service = service_fn(move |request: Request<Incoming>| {
                let (site, entry) = (site.clone(), entry.clone());
                async move {
                    let waited_since = entry.answering();
                    let left = (waited_since + limits.request_time).saturating_duration_since(Instant::now());
                    let (parts, body) = request.into_parts();
                    let response = match body_of(body, limits.body_bytes, left).await {
                        Some(body) => {
                            entry.read_whole();
                            match route(&site, mesh_peer, &Request::from_parts(parts, ()), &body) {
                                Answer::Now(response) => response,
                                Answer::Buy(asked, kind) => {
                                    orders::respond(&site, mesh_peer, &asked, kind, until).await
                                }
                                #[cfg(feature = "channels")]
                                Answer::Channel(asked) => crate::channels::respond(&site, mesh_peer, &asked).await,
                            }
                        }
                        None => plain(StatusCode::PAYLOAD_TOO_LARGE, "a body too large, or too slow"),
                    };
                    Ok::<_, Infallible>(response.map(|body| Answering { body, entry }))
                }
            });
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_time)
                .max_buf_size(limits.header_bytes.max(8192))
                .serve_connection(TokioIo::new(Heard { stream, heard }), service);
            let mut connection = std::pin::pin!(connection);
            tokio::select! {
                _ = connection.as_mut() => return,
                () = tokio::time::sleep_until(ends) => return,
                () = leave.notified() => connection.as_mut().graceful_shutdown(),
            }
            let _ = tokio::time::timeout_at(ends, connection).await;
        });
    }
}

/// Serve `listener` for as long as it accepts. `admit` says which peers are
/// talked to at all ([`on_the_mesh`], except in tests); one that is not is
/// closed without a word, and so is one more than the limits allow: more
/// than one address may have, or more than there are places for when no
/// connection can make room ([`Open`]).
pub async fn serve(listener: TcpListener, site: Arc<Site>, limits: Limits, admit: fn(IpAddr) -> bool) {
    accept(&Server::new(site, limits), listener, admit).await;
}

/// The same, for the connections of `server`.
pub async fn accept(server: &Server, listener: TcpListener, admit: fn(IpAddr) -> bool) {
    loop {
        let (stream, from): (_, SocketAddr) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // Out of descriptors, for instance: said, and tried again.
                eprintln!("fips-exit-payd: accept: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        if admit(from.ip()) {
            server.connection(stream, from.ip()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn site() -> Arc<Site> {
        let config = crate::config::Config::from_settings(&crate::config::settings(
            "ACCESS=paid\nPRICE_MSAT_PER_GB=2000000\nPACKAGES=1gb:1GB:1500:30\nPAY_PORT=5170\n",
        ))
        .unwrap()
        .unwrap();
        let exit = Exit {
            npub: "npub1Example".into(),
            address: "fd14::1".parse().unwrap(),
            name: "An exit".into(),
            about: String::new(),
            country: None,
        };
        Arc::new(Site::new(config, exit, Arc::new(Store::in_memory()), Seats::default(), Arc::default()))
    }

    fn get(path: &str, host: &str) -> Request<()> {
        Request::builder().uri(path).header(header::HOST, host).body(()).unwrap()
    }

    /// The mints' keys are read, by GET or HEAD, at once, from what was
    /// kept of the mints; anything else is refused.
    #[test]
    fn the_mints_keys_are_read_only() {
        let site = site();
        let peer = "fd99::2".parse().unwrap();
        let host = "npub1example.fips:5170";
        assert_eq!(respond(&site, peer, &get("/v1/mints/keys", host), b"").status(), StatusCode::OK);
        let head = Request::builder().method(Method::HEAD).uri("/v1/mints/keys").header(header::HOST, host);
        assert_eq!(respond(&site, peer, &head.body(()).unwrap(), b"").status(), StatusCode::OK);
        assert_eq!(
            respond(&site, peer, &post("/v1/mints/keys", "application/json", &[]), b"{}").status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    #[test]
    fn a_request_names_this_exit_or_is_refused() {
        let site = site();
        let peer = "fd99::2".parse().unwrap();
        for host in ["npub1example.fips:5170", "NPUB1EXAMPLE.FIPS:5170"] {
            assert_eq!(respond(&site, peer, &get("/v1/terms", host), b"").status(), StatusCode::OK, "{host}");
        }
        // Not the bare address either: it is reached only by way of the name.
        for host in [
            "[fd14::1]:5170",
            "[fd14::1]",
            "fd14::1:5170",
            "evil.example",
            "npub1example.fips",
            "npub1example.fips:80",
            "localhost:5170",
            "",
        ] {
            assert_eq!(
                respond(&site, peer, &get("/v1/terms", host), b"").status(),
                StatusCode::MISDIRECTED_REQUEST,
                "{host}"
            );
        }
        let no_host = Request::builder().uri("/v1/terms").body(()).unwrap();
        assert_eq!(respond(&site, peer, &no_host, b"").status(), StatusCode::MISDIRECTED_REQUEST);
    }

    #[test]
    fn what_there_is_and_what_there_is_not() {
        let (site, peer, host) = (site(), "fd99::2".parse().unwrap(), "npub1example.fips:5170");
        let terms = respond(&site, peer, &get("/v1/terms", host), b"");
        assert_eq!(terms.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(terms.headers()[header::CACHE_CONTROL], "no-store");
        let page = respond(&site, peer, &get("/", host), b"");
        assert_eq!(page.headers()[header::CONTENT_TYPE], "text/html; charset=utf-8");
        assert!(page.headers()[header::CONTENT_SECURITY_POLICY].to_str().unwrap().starts_with("default-src 'none'"));
        assert_eq!(respond(&site, peer, &get("/style.css", host), b"").status(), StatusCode::OK);
        for path in ["/v1/terms/", "/v2/terms", "/index.html", "/../etc/passwd", "/v1/orders/o1", "/v1/wallet"] {
            assert_eq!(respond(&site, peer, &get(path, host), b"").status(), StatusCode::NOT_FOUND, "{path}");
        }
        for method in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
            let request =
                Request::builder().method(method.clone()).uri("/v1/terms").header(header::HOST, host).body(()).unwrap();
            let response = respond(&site, peer, &request, b"");
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{method}");
            assert_eq!(response.headers()[header::ALLOW], "GET, HEAD");
        }
    }

    fn post(path: &str, kind: &str, headers: &[(&str, &str)]) -> Request<()> {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::HOST, "npub1example.fips:5170")
            .header(header::CONTENT_TYPE, kind);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(()).unwrap()
    }

    /// What changes something is not to be sent from a page elsewhere: JSON
    /// that no other page may send, or a form from this exit's own page.
    #[test]
    fn a_change_comes_from_here_or_from_a_program() {
        let (site, peer) = (site(), "fd99::2".parse().unwrap());
        let ours = "http://npub1example.fips:5170";
        let json = b"{}";
        let status = |request: Request<()>, body: &[u8]| respond(&site, peer, &request, body).status();
        // JSON: from a program (no origin), or from this page.
        assert_eq!(status(post("/v1/leave", "application/json", &[]), json), StatusCode::OK);
        assert_eq!(
            status(post("/v1/leave", "application/json; charset=utf-8", &[("origin", ours)]), json),
            StatusCode::OK
        );
        assert_eq!(status(post("/v1/leave", "Application/JSON", &[("sec-fetch-site", "none")]), json), StatusCode::OK);
        assert_eq!(status(post("/v1/leave", "text/plain", &[]), json), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(
            status(post("/v1/leave", "application/x-www-form-urlencoded", &[]), json),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(
            status(post("/v1/leave", "application/json", &[("origin", "http://evil.example")]), json),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(post("/v1/leave", "application/json", &[("sec-fetch-site", "cross-site")]), json),
            StatusCode::FORBIDDEN
        );
        // A form: from this page, and from nowhere else, nor from nowhere.
        let form = "application/x-www-form-urlencoded";
        assert_eq!(status(post("/leave", form, &[("origin", ours)]), b""), StatusCode::OK);
        assert_eq!(
            status(post("/leave", form, &[("origin", ours), ("sec-fetch-site", "same-origin")]), b""),
            StatusCode::OK
        );
        assert_eq!(status(post("/leave", form, &[]), b""), StatusCode::FORBIDDEN);
        assert_eq!(status(post("/leave", form, &[("origin", "null")]), b""), StatusCode::FORBIDDEN);
        // What a browser sends from this page when it hides the origin: the
        // marker no page can set says same-origin.
        assert_eq!(
            status(post("/leave", form, &[("origin", "null"), ("sec-fetch-site", "same-origin")]), b""),
            StatusCode::OK
        );
        assert_eq!(status(post("/leave", form, &[("sec-fetch-site", "same-origin")]), b""), StatusCode::OK);
        assert_eq!(
            status(post("/leave", form, &[("origin", "http://evil.example"), ("sec-fetch-site", "same-origin")]), b""),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(post("/leave", form, &[("origin", "null"), ("sec-fetch-site", "cross-site")]), b""),
            StatusCode::FORBIDDEN
        );
        assert_eq!(status(post("/leave", form, &[("origin", "http://evil.example")]), b""), StatusCode::FORBIDDEN);
        assert_eq!(
            status(post("/leave", form, &[("origin", ours), ("sec-fetch-site", "cross-site")]), b""),
            StatusCode::FORBIDDEN
        );
        assert_eq!(status(post("/leave", "text/plain", &[("origin", ours)]), b""), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        // The ways in are POST only; the terms are GET only.
        assert_eq!(status(get("/leave", "npub1example.fips:5170"), b""), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(status(get("/v1/package", "npub1example.fips:5170"), b""), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(status(get("/v1/orders", "npub1example.fips:5170"), b""), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(status(get("/buy", "npub1example.fips:5170"), b""), StatusCode::METHOD_NOT_ALLOWED);
    }

    /// A purchase comes in by the same two ways as any change, and is told
    /// apart from one before a mint is asked anything.
    #[test]
    fn a_purchase_comes_from_here_or_from_a_program() {
        let (site, peer) = (site(), "fd99::2".parse().unwrap());
        let ours = "http://npub1example.fips:5170";
        let form = "application/x-www-form-urlencoded";
        let buys = |request: Request<()>, body: &[u8]| match route(&site, peer, &request, body) {
            Answer::Buy(asked, kind) => Ok((asked.package, asked.token, asked.key, kind)),
            Answer::Now(response) => Err(response.status()),
            #[cfg(feature = "channels")]
            Answer::Channel(_) => Err(StatusCode::NOT_IMPLEMENTED),
        };
        let json = br#"{"package":"1gb","token":"cashuBabc"}"#;
        assert_eq!(
            buys(post("/v1/orders", "application/json", &[]), json),
            Ok(("1gb".into(), "cashuBabc".into(), None, Kind::Json))
        );
        assert_eq!(
            buys(post("/v1/orders", "application/json", &[]), br#"{"package":"1gb","token":"t","key":"k"}"#),
            Ok(("1gb".into(), "t".into(), Some("k".into()), Kind::Json))
        );
        assert_eq!(
            buys(post("/v1/orders", "application/json", &[("origin", "http://evil.example")]), json),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(buys(post("/v1/orders", "text/plain", &[]), json), Err(StatusCode::UNSUPPORTED_MEDIA_TYPE));
        for not_it in
            [&b"[\"1gb\",\"t\"]"[..], b"{}", br#"{"token":"t"}"#, br#"{"package":"1gb","token":"t","more":1}"#]
        {
            assert_eq!(buys(post("/v1/orders", "application/json", &[]), not_it), Err(StatusCode::BAD_REQUEST));
        }
        // No token: one is asked for by what answers a purchase, or an
        // invoice is, when the request says so.
        let ways = |request: Request<()>, body: &[u8]| match route(&site, peer, &request, body) {
            Answer::Buy(asked, _) => Ok((asked.token, asked.method, asked.mint)),
            Answer::Now(response) => Err(response.status()),
            #[cfg(feature = "channels")]
            Answer::Channel(_) => Err(StatusCode::NOT_IMPLEMENTED),
        };
        assert_eq!(
            ways(post("/v1/orders", "application/json", &[]), br#"{"package":"1gb"}"#),
            Ok((String::new(), None, None))
        );
        assert_eq!(
            ways(
                post("/v1/orders", "application/json", &[]),
                br#"{"package":"1gb","method":"bolt11","mint":"https://mint.example"}"#
            ),
            Ok((String::new(), Some("bolt11".into()), Some("https://mint.example".into())))
        );
        assert_eq!(
            ways(post("/buy", form, &[("origin", ours)]), b"package=1gb&method=bolt11"),
            Ok((String::new(), Some("bolt11".into()), None))
        );
        assert_eq!(
            buys(post("/buy", form, &[("origin", ours)]), b"package=1gb&token=cashuB+abc%0D%0Adef&key="),
            Ok(("1gb".into(), "cashuB abc\r\ndef".into(), None, Kind::Form))
        );
        assert_eq!(
            buys(post("/buy", form, &[("sec-fetch-site", "same-origin")]), b"package=1gb&token=t&key=abc"),
            Ok(("1gb".into(), "t".into(), Some("abc".into()), Kind::Form))
        );
        assert_eq!(buys(post("/buy", form, &[]), b"package=1gb&token=t"), Err(StatusCode::FORBIDDEN));
        assert_eq!(
            buys(post("/buy", form, &[("origin", "http://evil.example")]), b"package=1gb&token=t"),
            Err(StatusCode::FORBIDDEN)
        );
        // And on an exit that names no mint, it is answered at once.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let asked = orders::asked_json(json).unwrap();
        let soon = tokio::time::Instant::now() + Duration::from_secs(30);
        let answer = runtime.block_on(orders::respond(&site, peer, &asked, Kind::Json, soon));
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn a_body_too_large_is_refused() {
        let at = server(Limits::default(), |_| true).await;
        let mut request =
            b"POST /v1/package HTTP/1.1\r\nHost: npub1example.fips:5170\r\nContent-Type: application/json\r\n\
            Content-Length: 40000\r\nConnection: close\r\n\r\n"
                .to_vec();
        request.extend(std::iter::repeat_n(b' ', 40_000));
        let answer = exchange(at, &request).await;
        assert!(answer.starts_with("HTTP/1.1 413"), "{answer:.60}");
    }

    #[test]
    fn only_the_mesh_is_talked_to() {
        for peer in ["fd00::1", "fd99:8877::2"] {
            assert!(on_the_mesh(peer.parse().unwrap()), "{peer}");
        }
        for peer in ["::1", "fe80::1", "fc00::1", "2001:db8::1", "::ffff:10.0.0.1", "10.0.0.1", "127.0.0.1"] {
            assert!(!on_the_mesh(peer.parse().unwrap()), "{peer}");
        }
    }

    /// A whole exchange over a socket: the server as it runs, with the
    /// loopback address let in instead of the mesh.
    async fn server(limits: Limits, admit: fn(IpAddr) -> bool) -> SocketAddr {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, site(), limits, admit));
        at
    }

    async fn exchange(at: SocketAddr, request: &[u8]) -> String {
        let mut stream = TcpStream::connect(at).await.unwrap();
        stream.write_all(request).await.unwrap();
        let mut answer = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut answer)).await;
        String::from_utf8_lossy(&answer).into_owned()
    }

    #[tokio::test]
    async fn the_terms_over_a_socket_say_who_asked() {
        let at = server(Limits::default(), |_| true).await;
        let answer =
            exchange(at, b"GET /v1/terms HTTP/1.1\r\nHost: npub1example.fips:5170\r\nConnection: close\r\n\r\n").await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        let body = answer.split("\r\n\r\n").nth(1).unwrap();
        let terms: serde_json::Value = serde_json::from_str(body).unwrap();
        // Loopback, as an IPv6 address: in use, the mesh address of the caller.
        assert_eq!(terms["you"]["address"], "::1");
        assert_eq!(terms["price_msat_per_gb"], 2_000_000);
        assert_eq!(terms["methods"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn a_head_is_the_head_of_a_get() {
        let at = server(Limits::default(), |_| true).await;
        let get =
            exchange(at, b"GET /v1/terms HTTP/1.1\r\nHost: npub1example.fips:5170\r\nConnection: close\r\n\r\n").await;
        let head =
            exchange(at, b"HEAD /v1/terms HTTP/1.1\r\nHost: npub1example.fips:5170\r\nConnection: close\r\n\r\n").await;
        let (get_head, get_body) = get.split_once("\r\n\r\n").unwrap();
        let length =
            |text: &str| text.lines().find_map(|line| line.strip_prefix("content-length: ")).map(str::to_string);
        assert_eq!(length(&head.replace("\r\n\r\n", "")), length(get_head), "{head}");
        assert_eq!(length(get_head), Some(get_body.len().to_string()));
        assert!(head.ends_with("\r\n\r\n"), "no body: {head:?}");
    }

    #[tokio::test]
    async fn a_peer_off_the_mesh_gets_nothing() {
        let at = server(Limits::default(), on_the_mesh).await;
        let answer =
            exchange(at, b"GET /v1/terms HTTP/1.1\r\nHost: npub1example.fips:5170\r\nConnection: close\r\n\r\n").await;
        assert_eq!(answer, "", "closed without a word");
    }

    #[tokio::test]
    async fn a_header_too_large_or_too_slow_ends_the_connection() {
        let limits = Limits { header_time: Duration::from_millis(500), ..Limits::default() };
        let at = server(limits, |_| true).await;
        let mut big = b"GET /v1/terms HTTP/1.1\r\nHost: npub1example.fips:5170\r\nX-Filler: ".to_vec();
        big.extend(std::iter::repeat_n(b'x', 40_000));
        big.extend_from_slice(b"\r\n\r\n");
        let answer = exchange(at, &big).await;
        assert!(answer.starts_with("HTTP/1.1 431"), "{answer:.60}");
        // Half a header, and then nothing: closed when its time is up.
        let started = std::time::Instant::now();
        let mut stream = TcpStream::connect(at).await.unwrap();
        stream.write_all(b"GET /v1/terms HTTP/1.1\r\nHost: [fd").await.unwrap();
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut rest)).await;
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    }

    /// A connection is kept only so long for a request: after an answer,
    /// for its header's time, and for the whole of it, the request's.
    #[tokio::test]
    async fn a_request_and_the_wait_for_it_have_only_so_long() {
        let limits = Limits {
            header_time: Duration::from_millis(500),
            request_time: Duration::from_millis(1500),
            ..Limits::default()
        };
        let at = server(limits, |_| true).await;
        // Kept alive after its answer, and then quiet.
        let started = std::time::Instant::now();
        let mut stream = TcpStream::connect(at).await.unwrap();
        stream.write_all(b"GET /v1/terms HTTP/1.1\r\nHost: npub1example.fips:5170\r\n\r\n").await.unwrap();
        let mut answer = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut answer)).await;
        assert!(String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200"), "{answer:.40?}");
        assert!(started.elapsed() < Duration::from_secs(2), "closed: {:?}", started.elapsed());
        // A header in time, and then its body a byte at a time: answered
        // when the request's time is up, which the body does not have to
        // itself.
        let started = std::time::Instant::now();
        let (mut from, mut to) = TcpStream::connect(at).await.unwrap().into_split();
        to.write_all(
            b"POST /v1/package HTTP/1.1\r\nHost: npub1example.fips:5170\r\nContent-Type: application/json\r\n\
            Content-Length: 100\r\n\r\n",
        )
        .await
        .unwrap();
        let trickle = async move {
            while to.write_all(b" ").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        };
        let mut answer = Vec::new();
        tokio::select! {
            () = trickle => {}
            _ = tokio::time::timeout(Duration::from_secs(10), from.read_to_end(&mut answer)) => {}
        }
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.starts_with("HTTP/1.1 413"), "{answer:.40}");
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(1400) && took < Duration::from_secs(3), "{took:?}");
    }

    /// When every place is taken, a newcomer is let in where a connection
    /// only waits and has sent nothing; one in the middle of a request is
    /// left to finish it.
    #[tokio::test]
    async fn a_newcomer_has_room_made_by_one_that_only_waits() {
        let limits = Limits {
            connections: 2,
            header_time: Duration::from_secs(30),
            settle_time: Duration::from_millis(100),
            ..Limits::default()
        };
        let at = server(limits, |_| true).await;
        let request = b"GET /v1/terms HTTP/1.1\r\nHost: npub1example.fips:5170\r\nConnection: close\r\n\r\n";
        let mut busy = TcpStream::connect(at).await.unwrap();
        busy.write_all(b"GET /v1/terms HTTP/1.1\r\nHost: npub1").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut quiet = TcpStream::connect(at).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let answer = exchange(at, request).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "room was made: {answer:.40}");
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(Duration::from_secs(1), quiet.read_to_end(&mut rest)).await;
        assert!(matches!(closed, Ok(Ok(0))), "the quiet one went: {closed:?}");
        busy.write_all(b"example.fips:5170\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut answer = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), busy.read_to_end(&mut answer)).await;
        assert!(String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200"), "{answer:.40?}");
        // Where every connection is in the middle of a request, a newcomer
        // is closed, as it was.
        let mut held = Vec::new();
        for _ in 0..2 {
            let mut stream = TcpStream::connect(at).await.unwrap();
            stream.write_all(b"GET /").await.unwrap();
            held.push(stream);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(exchange(at, request).await, "", "no room");
    }

    /// A connection just made is let be for its settle time, though it has
    /// sent nothing yet: its request may be on its way. Then it makes room.
    #[tokio::test]
    async fn a_connection_just_made_is_let_be() {
        let limits = Limits {
            connections: 1,
            header_time: Duration::from_secs(30),
            settle_time: Duration::from_millis(500),
            ..Limits::default()
        };
        let at = server(limits, |_| true).await;
        let request = b"GET /v1/terms HTTP/1.1\r\nHost: npub1example.fips:5170\r\nConnection: close\r\n\r\n";
        let mut first = TcpStream::connect(at).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(exchange(at, request).await, "", "no room: the first is let be");
        first.write_all(request).await.unwrap();
        let mut answer = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), first.read_to_end(&mut answer)).await;
        assert!(String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200"), "{answer:.40?}");
        // One that has sent nothing for longer makes room.
        let mut second = TcpStream::connect(at).await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        let answer = exchange(at, request).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "room was made: {answer:.40}");
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(Duration::from_secs(1), second.read_to_end(&mut rest)).await;
        assert!(matches!(closed, Ok(Ok(0))), "the second went: {closed:?}");
    }

    #[tokio::test]
    async fn one_peer_has_only_so_many_connections() {
        let limits = Limits { per_peer: 2, ..Limits::default() };
        let at = server(limits, |_| true).await;
        // Two that stay open and say nothing.
        let held = [TcpStream::connect(at).await.unwrap(), TcpStream::connect(at).await.unwrap()];
        tokio::time::sleep(Duration::from_millis(200)).await;
        let third =
            exchange(at, b"GET /v1/terms HTTP/1.1\r\nHost: npub1example.fips:5170\r\nConnection: close\r\n\r\n").await;
        assert_eq!(third, "", "a third from the same address is closed");
        drop(held);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let again =
            exchange(at, b"GET /v1/terms HTTP/1.1\r\nHost: npub1example.fips:5170\r\nConnection: close\r\n\r\n").await;
        assert!(again.starts_with("HTTP/1.1 200"), "places are given back: {again:.40}");
    }
}
