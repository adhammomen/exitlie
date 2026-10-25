//! The README's findings are the survey page's findings, not a retyped copy.
//!
//! `survey/results.md` is what `exitlie survey --check` holds; this test holds
//! the README to that page, so a regenerated page that changes a count fails
//! here until the README follows it.

use std::path::Path;

use exitlie::survey::INJECTED_LIE;

fn read(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).unwrap()
}

/// The text between `<!-- name:begin -->` and `<!-- name:end -->`.
fn block<'a>(text: &'a str, name: &str) -> &'a str {
    let begin = format!("<!-- {name}:begin -->\n");
    let end = format!("<!-- {name}:end -->");
    let start = text.find(&begin).expect("begin marker") + begin.len();
    let stop = start + text[start..].find(&end).expect("end marker");
    &text[start..stop]
}

/// Rows of the page's per-program verdict table: (program, version, verdicts).
fn verdict_rows(page: &str) -> Vec<(String, String, Vec<String>)> {
    let table = page
        .split("\n## Verdicts\n")
        .nth(1)
        .expect("verdicts section")
        .split("\n## ")
        .next()
        .unwrap();
    table
        .lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| program "))
        .map(|l| {
            // The command column may hold `|` inside backticks; the eight
            // verdict columns are the last eight cells, so split from the right.
            let cells: Vec<&str> = l.trim_matches('|').split(" | ").collect();
            let verdicts = cells[cells.len() - 8..]
                .iter()
                .map(|c| c.trim().trim_matches('*').to_string())
                .collect();
            (
                cells[0].trim().to_string(),
                cells[1].trim().to_string(),
                verdicts,
            )
        })
        .collect()
}

#[test]
fn the_summary_table_is_the_pages() {
    let readme = read("README.md");
    let page = read("survey/results.md");
    let table = block(&readme, "summary");
    assert!(
        table.starts_with("| verdict | cells | programs with at least one |\n"),
        "{table}"
    );
    assert!(
        page.contains(table),
        "README summary table is not on survey/results.md:\n{table}"
    );
}

#[test]
fn the_program_count_and_the_liars_are_the_pages() {
    let readme = read("README.md");
    let page = read("survey/results.md");
    let rows = verdict_rows(&page);

    let title = page.lines().next().unwrap();
    assert!(
        title.contains(&format!(": {} installed", rows.len())),
        "{title}"
    );
    assert!(
        readme.contains(&format!(
            "\n{} installed programs, 8 failure cells",
            rows.len()
        )),
        "README does not state {} programs",
        rows.len()
    );

    let has = |v: &[String], label: &str| v.iter().any(|c| c == label);
    let liars: Vec<&str> = rows
        .iter()
        .filter(|(_, _, v)| has(v, "LIE"))
        .map(|(p, _, _)| p.as_str())
        .collect();
    let injected_only: Vec<&str> = rows
        .iter()
        .filter(|(_, _, v)| !has(v, "LIE") && has(v, INJECTED_LIE))
        .map(|(p, _, _)| p.as_str())
        .collect();
    assert_eq!(block(&readme, "liars").trim(), liars.join(", "));
    assert_eq!(
        block(&readme, "injected-only").trim(),
        injected_only.join(", ")
    );
    assert_eq!(
        block(&readme, "count").trim(),
        format!(
            "{} programs exit 0 after output was lost on a real failure; {} more do so only under an injected errno.",
            liars.len(),
            injected_only.len()
        )
    );
}

#[test]
fn the_programs_named_clean_have_no_lie() {
    let page = read("survey/results.md");
    let rows = verdict_rows(&page);
    let clean = [
        "jq", "gzip", "bzip2", "zstd", "sed", "gawk", "grep", "diff", "xxd", "docker",
    ];
    for name in clean {
        let row = rows.iter().find(|(p, _, _)| p == name).expect(name);
        assert!(
            !row.2.iter().any(|c| c.starts_with("LIE")),
            "{name} has a LIE"
        );
    }
    let coreutils: Vec<_> = rows
        .iter()
        .filter(|(_, v, _)| v.contains("GNU coreutils"))
        .collect();
    assert!(!coreutils.is_empty());
    for (p, _, v) in coreutils {
        assert!(!v.iter().any(|c| c.starts_with("LIE")), "{p} has a LIE");
    }
}

#[test]
fn the_example_one_liners_are_on_the_page() {
    let readme = read("README.md");
    let page = read("survey/results.md");
    let examples = readme
        .split("```console\n")
        .nth(1)
        .unwrap()
        .split("```")
        .next()
        .unwrap();
    let commands: Vec<&str> = examples
        .lines()
        .filter_map(|l| l.strip_prefix("$ "))
        .collect();
    assert_eq!(commands.len(), 2);
    for c in commands {
        assert!(
            page.lines().any(|l| l == c),
            "not a one-liner on the page: {c}"
        );
    }
}
