use piiscrub::{
    detect_stream, redact_stream, restore_stream, tokenize_stream, Kind, Options, Style, Vault,
};
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::process::ExitCode;

const USAGE: &str = "\
piiscrub - detect and redact PII in text

USAGE:
    piiscrub [OPTIONS] [FILE...]

Reads from stdin when no FILE is given (or FILE is '-'). Input is processed
line by line, so files of any size use constant memory.

OPTIONS:
        --mask             Replace letters and digits with '*' instead of [LABEL]
        --detect           Print findings (file:start-end  KIND) instead of
                           redacting; exits with status 1 if anything is found
        --tokenize <VAULT> Replace PII with reversible tokens like [EMAIL_1] and
                           save the originals to VAULT (created or extended)
        --restore <VAULT>  Replace tokens with the originals stored in VAULT
        --only <LIST>      Comma-separated kinds: email,phone,aadhaar,pan,card,
                           ip,ipv4,ipv6,gstin,ifsc,passport
    -h, --help             Show this help
    -V, --version          Show version";

enum Mode {
    Redact(Style),
    Detect,
    Tokenize(String),
    Restore(String),
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("piiscrub: {e}");
            ExitCode::from(2)
        }
    }
}

fn open(path: &str) -> Result<Box<dyn BufRead>, String> {
    if path == "-" {
        Ok(Box::new(io::stdin().lock()))
    } else {
        let file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
        Ok(Box::new(BufReader::new(file)))
    }
}

fn load_vault(path: &str, must_exist: bool) -> Result<Vault, String> {
    match std::fs::read_to_string(path) {
        Ok(tsv) => Vault::from_tsv(&tsv).map_err(|e| format!("{path}: {e}")),
        Err(e) if e.kind() == io::ErrorKind::NotFound && !must_exist => Ok(Vault::new()),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

fn save_vault(path: &str, vault: &Vault) -> Result<(), String> {
    write_private(path, vault.to_tsv().as_bytes()).map_err(|e| format!("{path}: {e}"))
}

/// The vault holds the very values being hidden, so keep it owner-only.
#[cfg(unix)]
fn write_private(path: &str, data: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data)
}

#[cfg(not(unix))]
fn write_private(path: &str, data: &[u8]) -> io::Result<()> {
    std::fs::write(path, data)
}

fn run() -> Result<ExitCode, String> {
    let mut mode = Mode::Redact(Style::Label);
    let mut mode_flag: Option<String> = None;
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
            "--mask" | "--detect" | "--tokenize" | "--restore" => {
                // Silently letting the last flag win would turn `--detect` in a
                // CI check into a redact that always succeeds.
                if let Some(previous) = mode_flag.replace(arg.clone()) {
                    return Err(format!("{previous} and {arg} cannot be used together"));
                }
                mode = match arg.as_str() {
                    "--mask" => Mode::Redact(Style::Mask),
                    "--detect" => Mode::Detect,
                    "--tokenize" => {
                        Mode::Tokenize(args.next().ok_or("--tokenize needs a vault file")?)
                    }
                    _ => Mode::Restore(args.next().ok_or("--restore needs a vault file")?),
                };
            }
            "--only" => {
                let list = args.next().ok_or("--only needs a comma-separated list")?;
                kinds = Kind::parse_list(&list).map_err(|name| format!("unknown kind: {name}"))?;
            }
            s if s.starts_with('-') && s != "-" => return Err(format!("unknown option: {s}")),
            _ => files.push(arg),
        }
    }
    if files.is_empty() {
        files.push("-".to_string());
    }

    let mut stdout = BufWriter::new(io::stdout().lock());
    let io_err = |e: io::Error| e.to_string();

    match mode {
        Mode::Redact(style) => {
            let opts = Options { style, kinds };
            for path in &files {
                redact_stream(open(path)?, &mut stdout, &opts).map_err(io_err)?;
            }
        }
        Mode::Detect => {
            let mut found = 0;
            for path in &files {
                let name = if path == "-" { "<stdin>" } else { path };
                found += detect_stream(open(path)?, &kinds, |kind, start, end| {
                    writeln!(stdout, "{name}:{start}-{end}\t{kind}")
                })
                .map_err(io_err)?;
            }
            stdout.flush().map_err(io_err)?;
            if found > 0 {
                return Ok(ExitCode::from(1));
            }
        }
        Mode::Tokenize(vault_path) => {
            let mut vault = load_vault(&vault_path, false)?;
            let result = files.iter().try_for_each(|path| {
                tokenize_stream(open(path)?, &mut stdout, &kinds, &mut vault).map_err(io_err)
            });
            // Save even after an error, so tokens already written can be restored.
            save_vault(&vault_path, &vault)?;
            result?;
        }
        Mode::Restore(vault_path) => {
            let vault = load_vault(&vault_path, true)?;
            for path in &files {
                restore_stream(open(path)?, &mut stdout, &vault).map_err(io_err)?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
