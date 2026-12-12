use easyims::config::Config;
use easyims::sim::store::Store;
use std::path::Path;

const HELP: &str = "easyims - Wi-Fi Calling for your own test SIMs

  easyims sim add NUMBER      create a SIM, for example: easyims sim add 1001
  easyims sim list            list SIMs, without keys
  easyims sim show NUMBER     show one SIM with its keys
  easyims sim import NUMBER IMSI [KI OPC [ICCID]]
                              add an existing SIM; without KI and OPC, asks
                              for them and the ICCID. Keys on a command line
                              show to other users while it runs, and stay in
                              the shell's history
  easyims sim link NUMBER IMSI
                              give a number to a SIM that's in Open5GS
  easyims sim set NUMBER vowifi=on|off volte=on|off wifi=on|off
                              what a SIM may do: Wi-Fi Calling, VoLTE (with
                              Open5GS), Wi-Fi login over RADIUS. All on at first
  easyims sim replace NUMBER  give a number a new SIM: new random IMSI, ICCID,
                              Ki and OPc. The number and its settings stay
  easyims sim edit NUMBER     change a SIM's IMSI, ICCID, Ki or OPc: asks for
                              each, and Enter keeps it
  easyims sim remove NUMBER   remove a SIM
  easyims sim esim NUMBER TEMPLATE OUT [--isim] [--iccid ICCID]
                              write an eSIM profile package (.der) for an
                              SM-DP+: a GSMA TS.48 test profile filled in
                              with this SIM. Its ISIM is taken out, so phones
                              use the USIM for IMS too; --isim keeps it, with
                              this SIM's identities. --iccid replaces the
                              SIM's ICCID in the profile. OUT holds the keys
  easyims serve               run the server
  easyims log [NUMBER|IMSI] [--limit N]
                              what subscribers did: connected, registered,
                              calls and texts (never what a text says)

  -c FILE                     settings (default: easyims.toml, if it exists)
  --json                      sim commands print JSON (add, show, import,
                              replace and edit print the keys too)

Not for emergency calls. It can't reach real phone numbers.";

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let (mut file, mut named) = ("easyims.toml".to_string(), false);
    if let Some(i) = args.iter().position(|a| a == "-c") {
        if i + 1 >= args.len() {
            eprintln!("easyims: -c needs a file name");
            std::process::exit(2);
        }
        (file, named) = (args.remove(i + 1), true);
        args.remove(i);
    }
    let json = args.iter().any(|a| a == "--json");
    let isim = args.iter().any(|a| a == "--isim");
    let mut iccid = None;
    if let Some(i) = args.iter().position(|a| a == "--iccid") {
        if i + 1 >= args.len() {
            eprintln!("easyims: --iccid needs a number");
            std::process::exit(2);
        }
        iccid = Some(args.remove(i + 1));
        args.remove(i);
    }
    let args: Vec<&str> = args.iter().map(|s| &s[..]).filter(|a| *a != "--json" && *a != "--isim").collect();
    if (isim || iccid.is_some()) && !matches!(args[..], ["sim", "esim", ..]) {
        eprintln!("easyims: --isim and --iccid are for sim esim");
        std::process::exit(2);
    }
    if let Err(e) = run(&args, Path::new(&file), named, json, isim, iccid.as_deref()) {
        eprintln!("easyims: {e}");
        std::process::exit(1);
    }
}

fn run(args: &[&str], file: &Path, named: bool, json: bool, isim: bool, iccid: Option<&str>) -> Result<(), String> {
    if !matches!(args, ["serve"] | ["sim", _, ..] | ["log", ..]) {
        println!("{HELP}");
        return Ok(());
    }
    let cfg = Config::load(file, named)?;
    let plmn = (&cfg.mcc[..], &cfg.mnc[..]);
    if args == ["serve"] {
        return easyims::server::serve(cfg);
    }
    if args[0] == "log" {
        return log(&cfg, &args[1..], json);
    }
    let mut store = Store::open(&cfg.data_dir)?;
    match args[1..] {
        ["add", n] => {
            store.add(plmn, n)?;
            show(&mut store, plmn, n, json)
        }
        ["show", n] => show(&mut store, plmn, n, json),
        ["list"] if json => {
            let list: Vec<_> = store.sims().iter().map(|s| serde_json::json!({
                "number": s.number, "imsi": s.imsi, "iccid": s.iccid,
                "vowifi": s.services.vowifi, "volte": s.services.volte, "wifi": s.services.wifi,
            })).collect();
            println!("{}", serde_json::to_string_pretty(&list).unwrap());
            Ok(())
        }
        ["list"] => {
            for s in store.sims() {
                println!("{:<16} IMSI {}  {}", s.number, s.imsi, s.services.describe());
            }
            Ok(())
        }
        ["link", n, imsi] => store.link(plmn, n, imsi),
        ["set", n, ref changes @ ..] if !changes.is_empty() => {
            let s = store.set_services(n, changes)?;
            if json {
                println!("{}", serde_json::json!({ "number": n, "vowifi": s.vowifi, "volte": s.volte, "wifi": s.wifi }));
            } else {
                println!("{n}: {}", s.describe());
            }
            Ok(())
        }
        ["remove", n] => store.remove(n),
        ["esim", n, template, out] => esim(&cfg, &mut store, n, Path::new(template), Path::new(out), json, isim, iccid),
        ["import", n, imsi, ref keys @ ..] if matches!(keys.len(), 0 | 2 | 3) => {
            // from the command line, or asked for: they stay out of the shell's history then
            let (ki, opc, iccid) = match keys {
                [ki, opc, rest @ ..] => (ki.to_string(), opc.to_string(), rest.first().map(|c| c.to_string()).unwrap_or_default()),
                _ => (ask("Ki")?, ask("OPc")?, ask("ICCID [none]")?),
            };
            store.import(plmn, n, imsi, &ki, &opc, (!iccid.is_empty()).then_some(&iccid[..]))?;
            if json {
                show(&mut store, plmn, n, true)?;
            }
            Ok(())
        }
        ["replace", n] => {
            store.replace(plmn, n)?;
            show(&mut store, plmn, n, json)
        }
        ["edit", n] => {
            let s = store.sims().iter().find(|s| s.number == n).ok_or(format!("no SIM has the number {n}"))?.clone();
            let or = |new: String, old: &str| if new.is_empty() { old.to_string() } else { new };
            let imsi = or(ask(&format!("IMSI [{}]", s.imsi))?, &s.imsi);
            let iccid = or(ask(&if s.iccid.is_empty() { "ICCID [none]".into() } else { format!("ICCID [{}]", s.iccid) })?, &s.iccid);
            // keys are never echoed back, not even the old ones
            let keep = if s.ki.is_empty() { "" } else { " [Enter keeps it]" };
            let ki = or(ask(&format!("Ki{keep}"))?, &s.ki);
            let opc = or(ask(&format!("OPc{keep}"))?, &s.opc);
            store.edit(n, &imsi, (!iccid.is_empty()).then_some(&iccid[..]), &ki, &opc)?;
            show(&mut store, plmn, n, json)
        }
        _ => {
            println!("{HELP}");
            Ok(())
        }
    }
}

/// Asks for a key on stdin. Not arguments: those show up in shell history and process lists.
fn ask(what: &str) -> Result<String, String> {
    eprint!("{what}: ");
    let mut s = String::new();
    std::io::stdin().read_line(&mut s).map(|_| s.trim().to_string()).map_err(|e| e.to_string())
}

fn esim(cfg: &Config, store: &mut Store, number: &str, template: &Path, out: &Path, json: bool, isim: bool, given: Option<&str>) -> Result<(), String> {
    use easyims::sim::esim::{personalize, Profile};
    let s = store.sims().iter().find(|s| s.number == number).ok_or(format!("no SIM has the number {number}"))?.clone();
    if template.canonicalize().ok().is_some_and(|t| out.canonicalize().ok() == Some(t)) {
        return Err("write the profile to a new file, not over the template".into());
    }
    let t = std::fs::read(template).map_err(|e| format!("{}: {e}", template.display()))?;
    if t.len() > 1 << 20 {
        return Err(format!("{} is too big for a profile package", template.display()));
    }
    // a SIM imported without one gets an ICCID made of its IMSI
    let iccid = if let Some(g) = given {
        easyims::sim::store::check_iccid(g).map_err(|e| format!("--iccid: {e}"))?;
        g.to_string()
    } else if s.iccid.is_empty() {
        let body = format!("89{}", s.imsi);
        let body = format!("{body:0<19}");
        format!("{body}{}", easyims::sim::store::luhn(&body))
    } else {
        s.iccid.clone()
    };
    let domain = cfg.ims_domain();
    let p = Profile { imsi: &s.imsi, iccid: &iccid, ki: &s.ki, opc: &s.opc, mnc_len: cfg.mnc.len(), domain: &domain, isim };
    let (der, sum) = personalize(&t, &p).map_err(|e| format!("{}: {e}", template.display()))?;
    easyims::sim::store::write_private(out, &der).map_err(|e| format!("{}: {e}", out.display()))?;
    if json {
        let v = serde_json::json!({ "number": number, "imsi": s.imsi, "iccid": iccid, "isim": sum.isim, "impi": sum.impi, "impu": sum.impu, "file": out.display().to_string() });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    println!("Wrote {} for {number}:\n", out.display());
    println!("  ICCID   {iccid}");
    println!("  IMSI    {}", s.imsi);
    let made = if sum.isim { "" } else { "  (no ISIM: the phone makes it from the IMSI)" };
    println!("  IMPI    {}{made}", sum.impi);
    println!("  IMPU    {}{made}", sum.impu);
    let isim = match (sum.isim, sum.keys) {
        (false, _) => "",
        (true, 1) => " (the ISIM uses the USIM's)",
        _ => " and the ISIM",
    };
    println!("  Keys    Milenage, the SIM's Ki and OPc, for the USIM{isim}");
    println!("\nIt holds the keys: keep it private, and delete it once your SM-DP+ has it.");
    Ok(())
}

fn show(store: &mut Store, plmn: (&str, &str), number: &str, json: bool) -> Result<(), String> {
    let s = store.sims().iter().find(|s| s.number == number).ok_or(format!("no SIM has the number {number}"))?;
    if json {
        // keys are empty for a SIM whose keys are in Open5GS
        let v = serde_json::json!({
            "number": s.number, "imsi": s.imsi, "iccid": s.iccid, "ki": s.ki.to_uppercase(), "opc": s.opc.to_uppercase(),
            "algorithm": "milenage", "mcc": plmn.0, "mnc": plmn.1,
            "vowifi": s.services.vowifi, "volte": s.services.volte, "wifi": s.services.wifi,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    if s.ki.is_empty() {
        println!("{} is IMSI {}. Its keys are in Open5GS.", s.number, s.imsi);
        return Ok(());
    }
    println!("Enter these at your eSIM provider:\n");
    println!("  ICCID         {}", s.iccid);
    println!("  IMSI          {}", s.imsi);
    // in capitals, as eSIM providers' forms want them
    println!("  Ki            {}", s.ki.to_uppercase());
    println!("  OPc           {}      (not OP)", s.opc.to_uppercase());
    println!("  Algorithm     Milenage");
    println!("  Home network  {}{}", plmn.0, plmn.1);
    println!("  Services      {}", s.services.describe());
    println!("\nIts phone number is {}. Keep Ki and OPc secret: they are the SIM.", s.number);
    Ok(())
}

/// Prints the subscribers' log.
fn log(cfg: &Config, args: &[&str], json: bool) -> Result<(), String> {
    let (mut who, mut limit) = (None, 50);
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--limit" => {
                limit = args.get(i + 1).and_then(|n| n.parse().ok()).ok_or("--limit needs a number")?;
                i += 1;
            }
            w if who.is_none() && !w.starts_with('-') => who = Some(w),
            x => return Err(format!("unknown option {x}")),
        }
        i += 1;
    }
    let entries = easyims::db::Db::read(&cfg.data_dir)?.entries(who, limit)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&entries).unwrap());
        return Ok(());
    }
    if entries.is_empty() {
        println!("Nothing yet.");
    }
    for e in entries {
        let who = if e.number.is_empty() { e.imsi.clone() } else { e.number.clone() };
        let peer = if e.peer.is_empty() { String::new() } else { format!(" {}", e.peer) };
        let detail = if e.detail.is_empty() { String::new() } else { format!(" ({})", e.detail) };
        println!("{} UTC  {who:<15}  {}{peer}{detail}", easyims::base::util::utc(e.time), e.event);
    }
    Ok(())
}
