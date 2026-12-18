use std::env;
use std::fs;
use std::process::ExitCode;

use wirewatch_ids::engine::{format_json_report, inspect_packets, EngineConfig, ScanReport};
use wirewatch_ids::pcap::parse_pcap;
use wirewatch_ids::sample::build_sample_pcap;

fn print_usage() {
    eprintln!(
        "Usage:\n  wirewatch demo [--json]\n  wirewatch scan <capture.pcap> [--json]\n  wirewatch gen-sample <out.pcap>"
    );
}

fn print_text_report(source: &str, report: &ScanReport) {
    println!(
        "Source: {source}\nIPv4 TCP/UDP packets inspected: {}",
        report.packets_inspected
    );
    if report.alerts.is_empty() {
        println!("Alerts: 0");
        return;
    }
    println!("Alerts ({}):", report.alerts.len());
    for (idx, alert) in report.alerts.iter().enumerate() {
        println!(
            "  [{}] [{}] {} (pkt #{}) {} -> {}",
            idx + 1,
            alert.severity,
            alert.rule,
            alert.packet_index,
            alert.src,
            alert.dst
        );
        println!("      {}", alert.detail);
    }
}

fn run_scan(label: &str, raw: &[u8], as_json: bool) -> Result<(), String> {
    let packets = parse_pcap(raw).map_err(|e| e.to_string())?;
    let report = inspect_packets(&packets, &EngineConfig::default());
    if as_json {
        println!("{}", format_json_report(label, &report));
    } else {
        print_text_report(label, &report);
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }

    let as_json = args.iter().any(|a| a == "--json");
    match args[0].as_str() {
        "demo" => {
            let raw = build_sample_pcap();
            if let Err(err) = run_scan("synthetic-sample.pcap", &raw, as_json) {
                eprintln!("error: {err}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        "gen-sample" => {
            let Some(path) = args.get(1) else {
                print_usage();
                return ExitCode::from(2);
            };
            let raw = build_sample_pcap();
            if let Err(err) = fs::write(path, &raw) {
                eprintln!("error writing {path}: {err}");
                return ExitCode::from(1);
            }
            println!("Wrote {} bytes to {path}", raw.len());
            ExitCode::SUCCESS
        }
        "scan" => {
            let Some(path) = args.get(1).filter(|a| !a.starts_with("--")) else {
                print_usage();
                return ExitCode::from(2);
            };
            let raw = match fs::read(path) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("error reading {path}: {err}");
                    return ExitCode::from(1);
                }
            };
            if let Err(err) = run_scan(path, &raw, as_json) {
                eprintln!("error: {err}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}
