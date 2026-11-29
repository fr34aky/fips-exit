//! The test mint, for a test that runs outside Rust (test/netns.sh):
//!
//! ```text
//! fips-exit-test-mint serve <[address]:port> [fee-ppk]   prints its URL, serves until killed
//! fips-exit-test-mint token <mint URL> <sat> [with-fee]  prints a token from that mint
//! fips-exit-test-mint hold <mint URL>                    its invoices are paid by `pay` from now on
//! fips-exit-test-mint pay <mint URL> <invoice>           that invoice of the mint's is paid
//! fips-exit-test-mint last <mint URL>                    prints the invoice, or the address, the mint gave last
//! fips-exit-test-mint deposit <mint URL> <address> <sat> that much arrives at an address the mint gave, confirmed
//! fips-exit-test-mint invoice <sat> [fails|hangs]        prints an invoice for a mint of these tests to pay
//! fips-exit-test-mint redeem <mint URL> <token>          redeems a token of that mint: prints what it was worth
//! ```

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    let done = runtime.block_on(async {
        match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            ["serve", listen, ref fee @ ..] => {
                let listen = listen.parse().map_err(|_| format!("{listen}: [address]:port"))?;
                let fee = fee.first().map_or(Ok(0), |fee| fee.parse().map_err(|_| format!("{fee}: per mille")))?;
                let url = fips_exit_test_mint::start(listen, fee).await?;
                println!("{url}");
                std::future::pending::<()>().await;
                Ok(())
            }
            ["token", mint, sat, ref with_fee @ ..] => {
                let sat = sat.parse().map_err(|_| format!("{sat}: sat"))?;
                let token = fips_exit_test_mint::new_token(mint, sat, with_fee == ["with-fee"]).await?;
                println!("{token}");
                Ok(())
            }
            ["hold", mint] => fips_exit_test_mint::hold(mint).await,
            ["pay", mint, invoice] => fips_exit_test_mint::pay(mint, invoice).await,
            ["invoice", sat, ref fate @ ..] => {
                let sat = sat.parse().map_err(|_| format!("{sat}: sat"))?;
                let fate = match fate {
                    [] | ["paid"] => fips_exit_test_mint::Fate::Paid,
                    ["fails"] => fips_exit_test_mint::Fate::Fails,
                    ["hangs"] => fips_exit_test_mint::Fate::Hangs,
                    _ => return Err("an invoice that is paid, that fails, or that hangs".to_string()),
                };
                println!("{}", fips_exit_test_mint::invoice(sat, fate));
                Ok(())
            }
            ["offer", ref sat @ ..] => {
                let sat = match sat {
                    [] => None,
                    [sat] => Some(sat.parse().map_err(|_| format!("{sat}: sat"))?),
                    _ => return Err("an offer of so many sat, or of any amount".to_string()),
                };
                println!("{}", fips_exit_test_mint::offer(sat));
                Ok(())
            }
            ["redeem", mint, token] => {
                let wallet = fips_exit_test_mint::wallet(mint).await?;
                let got = wallet.receive(token, Default::default()).await.map_err(|e| e.to_string())?;
                println!("{}", u64::from(got));
                Ok(())
            }
            ["deposit", mint, address, sat] => {
                let sat = sat.parse().map_err(|_| format!("{sat}: sat"))?;
                fips_exit_test_mint::deposit(mint, address, sat).await
            }
            ["last", mint] => {
                println!("{}", fips_exit_test_mint::last(mint).await?);
                Ok(())
            }
            _ => {
                Err("usage: fips-exit-test-mint serve <[address]:port> [fee-ppk] | token <mint URL> <sat> [with-fee] \
                      | hold <mint URL> | pay <mint URL> <invoice> | last <mint URL> \
                      | invoice <sat> [fails|hangs] | offer [sat] | redeem <mint URL> <token> \
                      | deposit <mint URL> <address> <sat>"
                    .to_string())
            }
        }
    });
    if let Err(e) = done {
        eprintln!("fips-exit-test-mint: {e}");
        std::process::exit(1);
    }
}
