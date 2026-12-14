# Running a relay on the mesh

A relay on the mesh is a Nostr relay that fips nodes reach over fips alone,
at `ws://<its node's npub>.fips`. Exits publish their adverts to it, and
`fips-exit-pay find` and fips2go phones find exits on it, even with no
internet at all. This sets one up from scratch:
[strfry](https://github.com/hoytech/strfry) in Docker, listening on the
node's fips address alone, taking what fips exits publish and nothing else
from strangers.

## What you need

- A Linux machine that runs fips all the time, with its key kept on disk
  (`/etc/fips/fips.key`): the node's npub is the relay's address, so it must
  stay the same. One that is always on: those who list the relay ask it
  each time they look for exits.
- Docker, Python 3 and git.
- Nothing else on port 80 of the node's fips address.

## 1. Get the files

```sh
git clone https://github.com/fr34aky/fips-exit
sudo mkdir -p /opt/fips-relay
sudo cp fips-exit/relay/* /opt/fips-relay/
```

They are all in `/opt/fips-relay`, and the steps below expect them there:

| | |
|---|---|
| `start` | runs strfry in Docker, at port 80 of the node's fips address |
| `strfry.conf` | strfry's settings: the relay's name, the write policy, and that it takes events of any age (the policy dates each kind itself) |
| `write-policy.py` | what the relay takes, and what it refuses |
| `prune-operator-lists` | the daily clean-up: operators' lists, old certificates of exits gone and their stamps' proofs, expired reports |
| `fips-relay.service`, `fips-relay-prune.service`, `fips-relay-prune.timer` | the systemd units for those |
| `fips-relay.nft` | the rule that lets the mesh in on port 80 |

## 2. Let the mesh in on port 80

fips's firewall drops whatever comes in over the mesh that nothing allows:

```sh
sudo cp /opt/fips-relay/fips-relay.nft /etc/fips/fips.d/
sudo nft -f /etc/fips/fips.nft
```

If ufw filters the machine as well:
`sudo ufw allow in on fips0 to any port 80 proto tcp`.

## 3. Start it

```sh
sudo cp /opt/fips-relay/*.service /opt/fips-relay/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fips-relay.service fips-relay-prune.timer
```

The first start downloads strfry's image. After a reboot it starts again on
its own, as soon as fips has its address.

## 4. Check it

The relay's address is the node's npub:

```sh
cat /etc/fips/fips.pub      # npub1…
```

From another node on the mesh (on this one, the firewall is not crossed):

```sh
curl -H 'Accept: application/nostr+json' http://npub1….fips/
```

It answers with `"name":"fips relay on the mesh"`. Then
`fips-exit-pay find --relays ws://npub1….fips` lists the exits that publish
to it: none yet, until step 5.

## 5. Tell exits and clients

Its URL is `ws://npub1….fips`, the node's npub in place of `npub1…`.

- **An exit** publishes to it once it is named in `ADVERT_RELAYS` in
  `/etc/fips-exit/config`, beside the default ones:

  ```sh
  ADVERT_RELAYS="default ws://npub1….fips"
  ```

  It publishes within the hour; `sudo fips-exit advert` does it now.
- **`fips-exit-pay find`** asks it with
  `--relays "default ws://npub1….fips"`.
- **fips2go:** *Settings*, *Mesh relays for finding exits*, one relay per
  line.

That is all. The sections below are for later.

## What it takes

Only what fips exits publish, from any key; `write-policy.py` checks each
event as a client reads it, and refuses the rest with its reason:

- **Exits' adverts:** kind 30078, `d` = `fips-exit`, an empty content, an
  expiration within 31 days, at most 30 tags and 8 KiB. They go when they
  expire, three hours after an exit stops.
- **Operators' lists:** kind 30078, `d` = `fips-exit-operator-list`, an
  empty content, at most one `name` and one `about`, at most 100 exits as
  `p` tags, nothing else. Once a day the prune job deletes the lists that
  no current advert names, and notes them in
  `/opt/fips-relay/operator-lists-pruned`, so that the policy refuses an
  older list of the same operator sent again. Why, in
  [the design](reputation.md#adverts-and-operators-lists).
- **Exits' certificates of their token keys:** kind 30078, `d` =
  `fips-exit-tokens:<period>:<key set>`, exactly as `fips-exit advert`
  signs them ([Reputation](reputation.md), *The certificate*): five token
  keys or none, dated by their period, no expiration, at most 8 tags and
  4 KiB, of period 693 (the first exits signed) or later, and at most
  three of a period from one key (counted since the relay started, and
  held to by the prune job, which keeps those with a proof first). The
  prune job deletes, once a day, those older than the last four periods
  whose exit has no current advert here: each exit sends all of its own
  again when it is back. What one key with a current advert may keep here
  grows by three certificates and nine proofs a period, as an exit's age
  needs every period. strfry's own default refuses events older than three
  years, these among them: `strfry.conf` sets that to 100 years.
- **The proofs of the certificates' stamps:** kind 1040 (NIP-03), by the
  author of a certificate kept here, whose `e` is that certificate and
  `k` is 30078, nothing else, its content an `.ots` file as `fips-exit
  advert` keeps one ([Reputation](reputation.md), *Stamps*): of that
  certificate's id, at most 4096 bytes, one path to one Bitcoin
  attestation. The relay cannot check the block (it has no internet);
  clients do. At most three of a certificate (counted since the relay
  started). Which certificates strfry holds the policy reads at most every
  ten minutes, for a proof of one it does not know: proofs of certificates
  the relay does not have, however many, cost an exit's proof nothing. The
  prune job deletes those whose certificate has gone.
- **Buyers' reports of exits:** kind 30078, `d` =
  `fips-exit-report:<exit>`, exactly as `fips-exit-pay report` signs them
  ([Reputation](reputation.md), *The report*): one to 50 tokens, an
  expiration 90 days after the report's date, at most 56 tags and 32 KiB,
  and at least one token that checks against a certificate of that exit
  the relay keeps. Buyers send reports to public relays; exits carry them
  here (`fips-exit advert`). At most 1000 report keys' reports of one exit
  a day (counted since the relay started). The prune job deletes those
  past their expiration, which strfry keeps a while.
- **Names put to reports:** kind 30078, `d` = `fips-exit-named:<report
  key>`, as *A name to a report* has them, with a proof that holds, and
  only while the report is here; at most three to a report (counted since
  the relay started). The prune job deletes those whose report has gone.

The policy asks strfry which certificates and reports it holds, with
`strfry scan` in strfry's container: `/app/strfry`, with strfry's own
config (`/etc/strfry.conf`, or `./strfry.conf` beside it). Where strfry
is elsewhere, `RELAY_STRFRY` in the container's environment names the
command, as `/app/strfry --config=/app/strfry.conf`.

To have it take everything from keys of your own as well, put them in
`/opt/fips-relay/authors`, in hex, one a line. It is read again when it
changes, and updating leaves it alone. What strfry brings in itself
(`strfry import`, `sync`, `stream`) is taken as your own too: a sync from
a relay that keeps old certificates brings them back until the next
prune.

## Keeping it up to date

Update the relay before the exits that publish to it, or with them: a
policy older than an exit refuses what is new in what the exit sends,
until it is updated. Nothing is lost meanwhile: each of the exit's runs
gives the relay again what it lacks.

Updating puts the new `write-policy.py` and `strfry.conf` in place of
those in `/opt/fips-relay`. If you changed either, see your changes
first, before pulling, while the clone still has the files you copied:

```sh
diff fips-exit/relay/write-policy.py /opt/fips-relay/write-policy.py
diff fips-exit/relay/strfry.conf /opt/fips-relay/strfry.conf
```

Nothing printed: you changed nothing. Otherwise keep what it shows, and
make those changes again after the update. Keys of your own belong in
`authors`, which updating leaves alone, as it leaves what the relay holds
and the pruned lists' record.

```sh
git -C fips-exit pull
sudo cp fips-exit/relay/* /opt/fips-relay/
```

Then steps 2 and 3 again, which put the firewall rule and the units in
place anew, and:

```sh
sudo systemctl restart fips-relay
```

strfry's version is the image's tag in `start`.

To check it:

```sh
sudo journalctl -u fips-relay -n 20
if held=$(sudo docker exec fips-relay ./strfry scan '{"kinds":[30078],"#t":["fips-exit-tokens"]}' 2>/dev/null); then echo "$held" | grep -c .; else echo "strfry cannot be asked"; fi
```

The log shows strfry started, and no `Traceback` from the write policy.
The second asks strfry as the policy does: it prints the number of exits'
certificates the relay holds, 0 or more, or *strfry cannot be asked*
where the relay is not running or its scan fails (*When something is
wrong*). Within the hour, each exit that publishes here says in its own
log (`sudo journalctl -u fips-exit-advert`, on the exit) that the relay
took its advert, `ws://npub1….fips: accepted`, and the certificates and
stamps it lacked, `… certificates and stamps given`. What the relay
refuses, the exit's log has as `refused as: blocked:` and the relay's
reason. *this relay on the mesh takes …*, a list of what it takes, means
the relay is older than the exit and does not know what it was sent; any
other reason is one of the relay's checks.

## When something is wrong

`sudo journalctl -u fips-relay` shows what the relay says.

- *fips0 has no fips address yet: is fips running?* fips is not up; the
  relay tries again every ten seconds. If fips's interface has another
  name, give it with `sudo systemctl edit fips-relay`:

  ```ini
  [Service]
  Environment=MESH_IF=<the interface>
  ```

- *address already in use:* something else listens on port 80 of the fips
  address.
- *this relay cannot look up its certificates now* (or *the report*, or
  *the certificate*), in what it answers a report, a name or a proof: the
  policy could not run `strfry scan` (`write policy: strfry scan: …` in
  the log says why), or asked it 120 times in the last minute for
  reports, for names, or for proofs. Where strfry is not `/app/strfry` with its
  config found by default, set `RELAY_STRFRY` (*What it takes*).
- Another node's `curl` waits and gives up: the firewall (step 2).
- What strfry holds is in `/opt/fips-relay/db`. To start it empty:
  `sudo systemctl stop fips-relay`, `sudo rm -r /opt/fips-relay/db`,
  `sudo systemctl start fips-relay`; exits publish again within the hour.

## Removing it

```sh
sudo systemctl disable --now fips-relay.service fips-relay-prune.timer
sudo rm -r /etc/systemd/system/fips-relay* /etc/fips/fips.d/fips-relay.nft
sudo systemctl daemon-reload
sudo nft -f /etc/fips/fips.nft
sudo rm -r /opt/fips-relay
```
