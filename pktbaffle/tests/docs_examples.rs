//! The README and `docs/` must show filters that compile and real output, and
//! the filters listed as different from libpcap must be accepted or rejected as
//! the list says.

use pktbaffle::{compile, compile_with_netmask, LinkType, Target};

#[test]
fn filter_examples_compile() {
    let mut lines = include_str!("../README.md")
        .lines()
        .chain(include_str!("../docs/filter-syntax.md").lines());
    let (mut count, mut failed) = (0, Vec::new());
    // Only `ip broadcast` needs it.
    let netmask = [255, 255, 255, 0].into();
    // Filter blocks are the fences with no language; one filter per line.
    while let Some(fence) = lines.find(|l| l.starts_with("```")) {
        let is_filters = fence == "```";
        for line in lines.by_ref().take_while(|l| *l != "```") {
            let filter = line.split('#').next().unwrap().trim();
            if !is_filters || filter.is_empty() {
                continue;
            }
            count += 1;
            for target in [Target::Classic, Target::Extended] {
                if let Err(error) =
                    compile_with_netmask(filter, LinkType::Ethernet, target, netmask)
                {
                    failed.push(format!("{filter:?} ({target:?}): {error:?}"));
                }
            }
        }
    }
    // Guards against the extraction silently finding nothing.
    assert!(count > 100, "only {count} filters found");
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The filters listed as accepted only here, or only by libpcap, still are on
/// our side. libpcap's side is not run.
#[test]
fn listed_differences_are_real() {
    for (heading, accepted) in [
        ("## Accepted here, rejected by libpcap", true),
        ("## Rejected here, accepted by libpcap", false),
    ] {
        let filters: Vec<_> = include_str!("../docs/libpcap-differences.md")
            .lines()
            .skip_while(|l| *l != heading)
            .skip(1)
            .take_while(|l| !l.starts_with("## "))
            .filter_map(|line| line.strip_prefix("| `")?.split_once("` |"))
            .flat_map(|(cell, _)| cell.split("`, `"))
            .collect();
        assert!(!filters.is_empty(), "no filters under {heading:?}");
        for f in filters {
            let result = compile(f, LinkType::Ethernet, Target::Classic);
            assert_eq!(result.is_ok(), accepted, "{f:?}: {result:?}; {heading:?}");
        }
    }
}

/// The listing and the AST in `docs/usage.md` are what the crate prints (#214).
#[test]
fn output_samples_are_real() {
    let usage = include_str!("../docs/usage.md").replace("\r\n", "\n");
    let prog = compile("tcp port 80", LinkType::Ethernet, Target::Classic).unwrap();
    let full = prog.as_classic().unwrap().to_string();
    assert!(usage.contains(full.trim_end()), "{full}");
    let count = format!("({} instructions)  target=Classic", full.lines().count());
    assert!(usage.contains(&count), "{count}");
    for line in usage.lines().filter(|l| l.starts_with("(0")) {
        assert!(full.lines().any(|l| l == line), "{line}");
    }

    let ast = pktbaffle::parse("host 10.0.0.1 and tcp port 22").unwrap();
    assert!(usage.contains(&format!("```\n{ast:#?}\n```")), "{ast:#?}");
}
