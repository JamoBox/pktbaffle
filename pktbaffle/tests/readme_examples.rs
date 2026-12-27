//! Every filter in the README's filter-language code blocks must compile.

use pktbaffle::{compile, LinkType, Target};

/// README filters that libpcap accepts and this crate cannot parse yet: a
/// parenthesised mask needs the arithmetic grammar of #169. They must still
/// fail, so whoever adds it has to empty this list.
const BLOCKED_ON_169: [&str; 2] = [
    "tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)",
    "tcp and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn",
];

#[test]
fn readme_filter_examples_compile() {
    let mut lines = include_str!("../README.md")
        .lines()
        .skip_while(|l| *l != "## Filter expression language")
        .skip(1)
        .take_while(|l| !l.starts_with("## "));
    let (mut count, mut failed) = (0, Vec::new());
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
                let result = compile(filter, LinkType::Ethernet, target);
                if result.is_err() != BLOCKED_ON_169.contains(&filter) {
                    let error = result.err();
                    failed.push(format!("{filter:?} ({target:?}): {error:?}"));
                }
            }
        }
    }
    // Guards against the extraction silently finding nothing.
    assert!(count > 100, "only {count} README filters found");
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
