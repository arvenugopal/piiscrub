use piiscrub::{detect_with, redact_with, Kind, Options, Style};
use std::io::{self, Read, Write};
use std::process::ExitCode;

const USAGE: &str = "\
piiscrub - detect and redact PII in text

USAGE:
    piiscrub [OPTIONS] [FILE...]

Reads from stdin when no FILE is given (or FILE is '-').

OPTIONS:
        --mask           Replace letters and digits with '*' instead of [LABEL]
        --detect         Print findings (file:start-end  KIND) instead of
                         redacting; exits with status 1 if anything is found
        --only <LIST>    Comma-separated kinds: email,phone,aadhaar,pan,card,ip,gstin,ifsc
    -h, --help           Show this help
    -V, --version        Show version";

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("piiscrub: {e}");
            ExitCode::from(2)
        }
    }
}

fn parse_kinds(list: &str) -> Result<Vec<Kind>, String> {
    list.split(',')
        .map(|name| Kind::from_name(name).ok_or_else(|| format!("unknown kind: {}", name.trim())))
        .collect()
}

fn read_input(path: &str) -> Result<String, String> {
    if path == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("stdin: {e}"))?;
        Ok(buf)
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
    }
}

fn run() -> Result<ExitCode, String> {
    let mut style = Style::Label;
    let mut detect_only = false;
    let mut kinds: Vec<Kind> = Kind::ALL.to_vec();
    let mut files: Vec<String> = Vec::new();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(ExitCode::SUCCESS);
            }
            "-V" | "--version" => {
                println!("piiscrub {}", env!("CARGO_PKG_VERSION"));
                return Ok(ExitCode::SUCCESS);
            }
            "--mask" => style = Style::Mask,
            "--detect" => detect_only = true,
            "--only" => {
                let list = args.next().ok_or("--only needs a comma-separated list")?;
                kinds = parse_kinds(&list)?;
            }
            s if s.starts_with('-') && s != "-" => return Err(format!("unknown option: {s}")),
            _ => files.push(arg),
        }
    }
    if files.is_empty() {
        files.push("-".to_string());
    }

    let opts = Options { style, kinds };
    let mut stdout = io::stdout().lock();
    let mut found = false;

    for path in &files {
        let text = read_input(path)?;
        if detect_only {
            let name = if path == "-" {
                "<stdin>"
            } else {
                path.as_str()
            };
            for f in detect_with(&text, &opts.kinds) {
                found = true;
                writeln!(stdout, "{name}:{}-{}\t{}", f.start, f.end, f.kind)
                    .map_err(|e| e.to_string())?;
            }
        } else {
            stdout
                .write_all(redact_with(&text, &opts).as_bytes())
                .map_err(|e| e.to_string())?;
        }
    }

    Ok(if detect_only && found {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}
