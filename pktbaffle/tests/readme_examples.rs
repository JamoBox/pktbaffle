//! Every filter in the README's filter-language code blocks must compile, and
//! those it lists as different from libpcap must be accepted or rejected as it says.

use pktbaffle::{compile, compile_with_netmask, LinkType, Target};

/// The README's lines under `heading`, up to the next heading of its level.
fn section(heading: &'static str) -> impl Iterator<Item = &'static str> {
    let level = heading.split_inclusive(' ').next().unwrap();
    include_str!("../README.md")
        .lines()
        .skip_while(move |l| *l != heading)
        .skip(1)
        .take_while(move |l| !l.starts_with(level))
}

#[test]
fn readme_filter_examples_compile() {
    let mut lines = section("## Filter expression language");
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
    assert!(count > 100, "only {count} README filters found");
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The filters listed as accepted only here, or only by libpcap, still are on
/// our side. libpcap's side is not run.
#[test]
fn readme_lists_real_differences() {
    for (heading, accepted) in [
        ("### Accepted here, rejected by libpcap", true),
        ("### Rejected here, accepted by libpcap", false),
    ] {
        let filters: Vec<_> = section(heading)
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

/// The README's listings (`tcp port 80` and `tcp and port 80` are one program)
/// and its AST are what the crate prints (#214).
#[test]
fn readme_output_samples_are_real() {
    let readme = include_str!("../README.md").replace("\r\n", "\n");
    let listing = |f| {
        let prog = compile(f, LinkType::Ethernet, Target::Classic).unwrap();
        prog.as_classic().unwrap().to_string()
    };
    let full = listing("tcp port 80");
    assert_eq!(full, listing("tcp and port 80"));
    assert!(readme.contains(full.trim_end()), "{full}");
    let count = format!("({} instructions)  target=Classic", full.lines().count());
    assert!(readme.contains(&count), "{count}");
    for line in readme.lines().filter(|l| l.starts_with("(0")) {
        assert!(full.lines().any(|l| l == line), "{line}");
    }

    let ast = pktbaffle::parse("host 10.0.0.1 and tcp port 22").unwrap();
    assert!(readme.contains(&format!("```\n{ast:#?}\n```")), "{ast:#?}");
}
