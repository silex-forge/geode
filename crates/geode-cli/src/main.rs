//! `geode check <dossier>`, `geode pack <dossier> <sortie.geode>`,
//! `geode inspect <fichier.geode>`.

use std::path::Path;
use std::process::ExitCode;

use geode_format::card::Card;

const USAGE: &str = "usage : geode check <dossier>\n        geode pack <dossier> <sortie.geode>\n        geode inspect <fichier.geode>";

fn summary(card: &Card) -> String {
    match card.encode() {
        Ok(bytes) => geode_cli::describe(card, &bytes),
        Err(error) => format!("fiche : {error:?}\n"),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["check", dir] => geode_cli::check(Path::new(dir)).map(|card| {
            print!("{}", summary(&card));
            println!("check : conforme");
        }),
        ["pack", dir, out] => geode_cli::pack(Path::new(dir), Path::new(out)).map(|card| {
            print!("{}", summary(&card));
            println!("pack : {out} écrit");
        }),
        ["inspect", file] => geode_cli::inspect(Path::new(file)).map(|package| {
            print!(
                "{}",
                geode_cli::describe(&package.card, &package.card_bytes)
            );
            println!(
                "inspect : paquet vérifié (enveloppe de {} octets, sans signature avant G.3)",
                package.envelope.len()
            );
        }),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("geode : {error}");
            ExitCode::FAILURE
        }
    }
}
