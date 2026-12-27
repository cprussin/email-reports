//! Charts of messages by day, as SVG.

use maud::{Html, html};

use crate::Day;
use crate::data::FAILURES;
use crate::parts::{day as short, label, number};

/// How a chart is drawn. Its text would be too small to read if it shrank to
/// fit a phone, so a phone gets its own.
struct Size {
    class: &'static str,
    width: f64,
    /// Dates written under the axis.
    labels: usize,
    has_tips: bool,
}

const SIZES: [Size; 2] = [
    Size {
        class: "chart wide",
        width: 960.0,
        labels: 6,
        has_tips: true,
    },
    Size {
        class: "chart narrow",
        width: 340.0,
        labels: 4,
        has_tips: false,
    },
];

const HEIGHT: f64 = 240.0;

/// Room for the axis's numbers.
const LEFT: f64 = 48.0;

/// Room for what the pointer is on.
const TOP: f64 = 28.0;

/// Room for the dates.
const BOTTOM: f64 = 24.0;

const MAX_COLUMN: f64 = 24.0;

/// Between columns, and between the parts of one.
const GAP: f64 = 2.0;

const RADIUS: f64 = 4.0;

/// One part of a column.
struct Part {
    class: usize,
    y: f64,
    height: f64,
    is_top: bool,
}

/// Stacked columns of failures. `link` is where each day's leads.
pub(crate) fn render(days: &[Day], link: &dyn Fn(&str) -> String) -> Html {
    let most = days.iter().map(Day::failures).max().unwrap_or_default();
    if most == 0 {
        return html! { p.muted { "None in this period." } };
    }
    html! {
        ul.legend {
            @for (index, category) in FAILURES.iter().enumerate() {
                li { span class={ "key series-" (index) } {} (label(*category)) }
            }
        }
        @for size in &SIZES { (draw(size, days, round_up(most), link)) }
        details {
            summary { "As a list" }
            table.rows.pairs {
                thead {
                    tr {
                        th { "Day" }
                        @for category in FAILURES { th.number { (label(category)) } }
                    }
                }
                tbody {
                    @for day in days.iter().rev().filter(|day| day.failures() > 0) {
                        tr {
                            td { a.row href=(link(&day.date)) { (short(&day.date)) } }
                            @for category in FAILURES {
                                td.number.zero[day.of(category) == 0] data-label=(label(category)) { (number(day.of(category))) }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn draw(size: &Size, days: &[Day], top: u64, link: &dyn Fn(&str) -> String) -> Html {
    let end = size.width;
    let slot = (end - LEFT) / float(days.len());
    let width = (slot - GAP).clamp(1.0, MAX_COLUMN);
    let label_every = days.len().div_ceil(size.labels).max(1);
    let baseline = HEIGHT - BOTTOM;
    html! {
        svg class=(size.class) viewBox={ "0 0 " (end) " " (HEIGHT) } aria-label="DMARC failures by day" {
            @for (value, y) in [(top, TOP), (top.div_euclid(2), f64::midpoint(TOP, baseline))] {
                @if value == top || top.is_multiple_of(2) {
                    line.grid x1=(LEFT) x2=(end) y1=(y) y2=(y) {}
                    text.axis x=(LEFT - 8.0) y=(y + 4.0) text-anchor="end" { (number(value)) }
                }
            }
            line.baseline x1=(LEFT) x2=(end) y1=(baseline) y2=(baseline) {}
            @for (index, day) in days.iter().enumerate() {
                @let x = float(index).mul_add(slot, LEFT);
                @let has_failures = day.failures() > 0;
                a.day href=[has_failures.then(|| link(&day.date))]
                    aria-label=[has_failures.then(|| describe(day))] {
                    rect.hit x=(x) y=(TOP) width=(slot) height=(baseline - TOP) {}
                    @for part in parts(day, top) {
                        path class={ "series-" (part.class) }
                            d=(column(x + (slot - width) / 2.0, width, &part)) {}
                    }
                    @if size.has_tips {
                        text.tip x=(end) y="14" text-anchor="end" { (describe(day)) }
                    }
                }
                @if index.is_multiple_of(label_every) {
                    text.axis x=(x + slot / 2.0) y=(HEIGHT - 6.0) text-anchor="middle" {
                        (short(&day.date))
                    }
                }
            }
        }
    }
}

/// A line of every message, to go beside their total.
pub(crate) fn spark(days: &[Day]) -> Html {
    let total = |day: &Day| day.pass.saturating_add(day.failures());
    let most = days.iter().map(total).max().unwrap_or_default();
    let step = 100.0 / float(days.len().saturating_sub(1).max(1));
    let points: Vec<_> = days
        .iter()
        .enumerate()
        .map(|(index, day)| {
            let y = (float(total(day)) / float(most)).mul_add(-20.0, 22.0);
            format!("{:.1} {y:.1}", float(index) * step)
        })
        .collect();
    let line = format!("M{}", points.join("L"));
    html! {
        @if most > 0 && days.len() > 1 {
            svg.spark viewBox="0 0 100 24" preserveAspectRatio="none" aria-hidden="true" {
                path.area d={ (line) "L100 24L0 24z" } {}
                path.line d=(line) {}
            }
        }
    }
}

fn describe(day: &Day) -> String {
    let counts: Vec<_> = FAILURES
        .iter()
        .filter(|category| day.of(**category) > 0)
        .map(|category| format!("{} {}", label(*category), number(day.of(*category))))
        .collect();
    if counts.is_empty() {
        format!("{}: no failures", short(&day.date))
    } else {
        format!("{}: {}", short(&day.date), counts.join(" · "))
    }
}

/// The parts of a day's column, from the baseline up.
fn parts(day: &Day, top: u64) -> Vec<Part> {
    let scale = (HEIGHT - BOTTOM - TOP) / float(top);
    let mut y = HEIGHT - BOTTOM;
    let mut parts: Vec<Part> = Vec::new();
    for (class, category) in FAILURES.iter().enumerate() {
        let full = float(day.of(*category)) * scale;
        if full > 0.0 {
            let gap = if parts.is_empty() { 0.0 } else { GAP };
            y -= full;
            parts.push(Part {
                class,
                y,
                height: (full - gap).max(1.0),
                is_top: false,
            });
        }
    }
    if let Some(part) = parts.last_mut() {
        part.is_top = true;
    }
    parts
}

/// A rectangle, rounded at the top if it ends its column.
fn column(x: f64, width: f64, part: &Part) -> String {
    let radius = if part.is_top {
        RADIUS.min(width / 2.0).min(part.height)
    } else {
        0.0
    };
    let side = part.height - radius;
    let flat = radius.mul_add(-2.0, width);
    let bottom = part.y + part.height;
    format!(
        "M{x:.1} {bottom:.1}v-{side:.1}q0 -{radius:.1} {radius:.1} -{radius:.1}\
         h{flat:.1}q{radius:.1} 0 {radius:.1} {radius:.1}v{side:.1}z"
    )
}

/// The next number up that reads well on an axis: 1, 2 or 5, then zeros.
fn round_up(value: u64) -> u64 {
    let mut step = 1_u64;
    loop {
        for factor in [1, 2, 5] {
            let rounded = step.saturating_mul(factor);
            if rounded >= value {
                return rounded;
            }
        }
        step = step.saturating_mul(10);
    }
}

/// Close enough to draw with.
fn float(value: impl TryInto<u32>) -> f64 {
    f64::from(value.try_into().unwrap_or(u32::MAX))
}

#[cfg(test)]
mod tests {
    use super::{parts, render, round_up};
    use crate::Day;

    fn day(unknown: u64, known_forwarder: u64) -> Day {
        Day {
            date: "2026-12-25".to_owned(),
            unknown,
            known_forwarder,
            ..Day::default()
        }
    }

    #[test]
    fn the_axis_ends_on_a_round_number() {
        assert_eq!(round_up(1), 1);
        assert_eq!(round_up(3), 5);
        assert_eq!(round_up(51), 100);
        assert_eq!(round_up(u64::MAX), u64::MAX);
    }

    #[test]
    fn a_full_column_reaches_the_top() {
        let parts = parts(&day(5, 5), 10);
        assert_eq!(parts.len(), 2);
        assert!((parts[1].y - super::TOP).abs() < 0.001);
        assert!(parts[1].is_top && !parts[0].is_top);
    }

    #[test]
    fn a_phone_gets_its_own_chart() {
        let chart = render(&[day(1, 0)], &str::to_owned).into_string();
        assert!(chart.contains("class=\"chart wide\""));
        assert!(chart.contains("class=\"chart narrow\""));
    }

    #[test]
    fn a_quiet_period_has_no_chart() {
        assert_eq!(
            render(&[day(0, 0)], &str::to_owned).into_string(),
            "<p class=\"muted\">None in this period.</p>"
        );
    }
}
