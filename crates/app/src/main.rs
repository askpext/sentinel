#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
use gpui_kit::{
    component::{
        Theme, ThemeMode,
        input::{Input, InputState},
        table::{Column, DataTable, TableDelegate, TableState},
    },
    prelude::*,
    *,
};
use sentinel_core::{
    Fact, Report,
    ai::{self, PRESETS},
    worker::scan,
};
use std::{path::PathBuf, sync::Arc};
const CYAN: u32 = 0x22d3ee;
const LINE: u32 = 0x303030;
const MUTED: u32 = 0xababab;
const WHITE: u32 = 0xffffff;
const PANEL: u32 = 0x0a0a0a;
const WARN: u32 = 0xfacc15;
const RED: u32 = 0xef4444;
const TABS: [&str; 5] = [
    "Overview",
    "Network & strings",
    "Sections",
    "Permissions & hooks",
    "AI analyst",
];
fn color(s: u8) -> u32 {
    match s {
        45.. => RED,
        15.. => WARN,
        _ => CYAN,
    }
}
fn row() -> Div {
    div().flex().items_center().gap_3()
}
fn col() -> Div {
    div().flex().flex_col().gap_3()
}
fn label(s: impl Into<SharedString>, ink: u32) -> Div {
    div().text_color(rgb(ink)).child(s.into())
}
fn button(s: impl Into<SharedString>, active: bool) -> Stateful<Div> {
    let s = s.into();
    div()
        .id(s.clone())
        .flex_none()
        .cursor_pointer()
        .px_3()
        .py_2()
        .bg(rgb(if active { WHITE } else { PANEL }))
        .text_color(rgb(if active { 0 } else { WHITE }))
        .border_1()
        .border_color(rgb(if active { WHITE } else { LINE }))
        .hover(|s| s.bg(rgb(CYAN)).text_color(rgb(0)))
        .child(s)
}
fn meter(f: f32, c: u32) -> Div {
    div()
        .w(px(130.))
        .h(px(6.))
        .bg(rgb(LINE))
        .child(div().h_full().w(relative(f.clamp(0., 1.))).bg(rgb(c)))
}
struct Evidence(Vec<(usize, Fact)>);
impl TableDelegate for Evidence {
    fn columns_count(&self, _: &App) -> usize {
        5
    }
    fn rows_count(&self, _: &App) -> usize {
        self.0.len()
    }
    fn column(&self, i: usize, _: &App) -> Column {
        let (k, w) = [
            ("ID", 65.),
            ("WEIGHT", 94.),
            ("INDICATOR", 200.),
            ("OBSERVATION", 420.),
            ("LOCATION", 480.),
        ][i];
        Column::new(k, k).width(px(w))
    }
    fn render_td(
        &mut self,
        i: usize,
        j: usize,
        _: &mut Window,
        _: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let (id, f) = &self.0[i];
        let c = if f.points > 0 { WARN } else { WHITE };
        match j {
            0 => label(format!("#{id}"), MUTED),
            1 => label(format!("+{}", f.points), c),
            2 => label(f.group.clone(), c),
            3 if matches!(f.group.as_str(), "Entropy" | "Section") => {
                let e = f
                    .value
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f32>().ok())
                    .unwrap_or_default();
                row()
                    .child(meter(e / 8., if e > 7. { WARN } else { CYAN }))
                    .child(f.value.clone())
            }
            3 => label(f.value.clone(), WHITE),
            _ => label(f.at.clone(), MUTED),
        }
    }
}
struct Desk {
    report: Option<Arc<Report>>,
    recent: Vec<PathBuf>,
    busy: bool,
    status: String,
    tab: usize,
    settings: bool,
    offline: bool,
    provider: usize,
    fields: [Entity<InputState>; 5],
    table: Entity<TableState<Evidence>>,
    analysis: String,
}
impl Desk {
    fn new(w: &mut Window, cx: &mut Context<Self>) -> Self {
        let fields = [
            ("Find an indicator or location…", ""),
            ("API base URL", PRESETS[0].1),
            ("Model", PRESETS[0].2),
            ("API key · current session", ""),
            ("Optional context for the analyst", ""),
        ]
        .map(|(hint, value)| {
            cx.new(|cx| {
                InputState::new(w, cx)
                    .placeholder(hint)
                    .default_value(value)
                    .masked(hint.starts_with("API key"))
            })
        });
        cx.observe(&fields[0], |s, _, cx| s.filter(cx)).detach();
        Self {
            report: None,
            recent: vec![],
            busy: false,
            status: String::new(),
            tab: 0,
            settings: false,
            offline: true,
            provider: 0,
            fields,
            analysis: String::new(),
            table: cx.new(|cx| TableState::new(Evidence(vec![]), w, cx)),
        }
    }
    fn filter(&mut self, cx: &mut Context<Self>) {
        let q = self.fields[0].read(cx).value().to_lowercase();
        let mut rows: Vec<_> = self
            .report
            .iter()
            .flat_map(|r| r.facts.iter().enumerate())
            .filter(|(_, f)| {
                let visible = match self.tab {
                    1 => matches!(
                        f.group.as_str(),
                        "URL" | "IP" | "Webhook" | "Path" | "Network"
                    ),
                    2 => matches!(f.group.as_str(), "Entropy" | "Section" | "Signature"),
                    3 => {
                        f.group.contains("ermission")
                            || matches!(
                                f.group.as_str(),
                                "Install hook"
                                    | "Pipe to shell"
                                    | "Android"
                                    | "Dynamic execution"
                                    | "Encoded blob"
                                    | "Dynamic loading"
                                    | "Native library"
                                    | "Persistence"
                            )
                    }
                    _ => true,
                };
                visible
                    && (q.is_empty()
                        || format!("{} {} {}", f.group, f.value, f.at)
                            .to_lowercase()
                            .contains(&q))
            })
            .map(|(i, f)| (i, f.clone()))
            .collect();
        rows.sort_by_key(|(_, f)| std::cmp::Reverse(f.points));
        self.table.update(cx, |t, cx| {
            t.delegate_mut().0 = rows;
            t.refresh(cx)
        });
        cx.notify()
    }
    fn pick(&mut self, dir: bool, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: !dir,
            directories: dir,
            multiple: false,
            prompt: Some("Inspect".into()),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(mut paths))) = rx.await
                && let Some(p) = paths.pop()
            {
                let _ = this.update(cx, |s, cx| s.start(p, cx));
            }
        })
        .detach()
    }
    fn start(&mut self, p: PathBuf, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.status = "Reading local evidence…".into();
        self.report = None;
        self.analysis.clear();
        self.settings = false;
        self.tab = 0;
        cx.notify();
        let task = cx.background_spawn(async move {
            let result = scan(&p);
            (p, result)
        });
        cx.spawn(async move |this, cx| {
            let (p, result) = task.await;
            let _ = this.update(cx, |s, cx| {
                s.busy = false;
                match result {
                    Ok(r) => {
                        s.status = String::new();
                        s.recent.retain(|q| q != &p);
                        s.recent.insert(0, p);
                        s.recent.truncate(5);
                        s.report = Some(Arc::new(r));
                        s.filter(cx)
                    }
                    Err(e) => s.status = format!("Inspection stopped · {e:#}"),
                };
                cx.notify()
            });
        })
        .detach()
    }
    fn run(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if self.offline {
            self.settings = true;
            cx.notify();
            return;
        }
        let Some(r) = self.report.clone() else { return };
        let val = |i: usize| self.fields[i].read(cx).value().to_string();
        let cfg = ai::Config {
            base: val(1),
            model: val(2),
            key: val(3),
            anthropic: self.provider == 4,
        };
        let note = val(4);
        self.tab = 4;
        self.busy = true;
        self.status = "Waiting for provider…".into();
        self.analysis.clear();
        cx.notify();
        let task = cx.background_spawn(async move {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let a = rt.block_on(ai::analyze(&r, cfg, &note))?;
            let mut out = format!("{}\n\nMISMATCHES\n", a.verdict_summary);
            for (title, flags) in [
                ("", a.suspicious_mismatches),
                ("\nRED FLAGS\n", a.red_flags),
            ] {
                out.push_str(title);
                if flags.is_empty() {
                    out.push_str("None reported\n")
                }
                for f in flags {
                    out.push_str(&format!("#{}  {}\n", f.id, f.explanation))
                }
            }
            Ok::<_, anyhow::Error>(format!(
                "{out}\nCAVEATS\n{}\n\nNEXT STEP\n{}",
                a.false_positive_notes.join("\n"),
                a.recommended_action
            ))
        });
        cx.spawn(async move |this, cx| {
            let res = task.await;
            let _ = this.update(cx, |s, cx| {
                s.analysis = res.unwrap_or_else(|e| format!("Analysis failed · {e}"));
                s.busy = false;
                s.status.clear();
                cx.notify()
            });
        })
        .detach()
    }
    fn drawer(&self, cx: &mut Context<Self>) -> Div {
        col().w(px(328.)).flex_none().bg(rgb(PANEL)).p_4().border_l_1().border_color(rgb(LINE))
 .child(label("ANALYST  /  SETTINGS",WHITE))
 .child(button(if self.offline{"Offline only   /   ON"}else{"Offline only   /   OFF"},self.offline).on_click(cx.listener(|s,_,_,cx|{if !s.busy{s.offline = !s.offline;cx.notify()}})))
 .child(row().flex_wrap().children(PRESETS.iter().enumerate().map(|(i,p)|button(p.0,i==self.provider).on_click(cx.listener(move|s,_,w,cx|{
 s.provider=i;for(j,v)in [(1,p.1),(2,p.2),(3,"")]{s.fields[j].update(cx,|f,cx|f.set_value(v,w,cx))}cx.notify()
 })))))
 .children(["BASE URL","MODEL","API KEY","NOTE"].iter().enumerate().map(|(i,h)|col().gap_1().child(label(*h,MUTED)).child(Input::new(&self.fields[i+1]))))
 .child(label("Run sends category counts and your note to this URL. Avoid private details. Keys stay in memory.",MUTED))
 .child(button("Done",true).on_click(cx.listener(|s,_,_,cx|{s.settings=false;cx.notify()})))
    }
}

impl Desk {
    fn landing(&self, cx: &mut Context<Self>) -> Div {
        col()
            .flex_1()
            .p_6()
            .gap_5()
            .child(
                row()
                    .justify_between()
                    .child(label("01    /    INPUT", MUTED))
                    .child(label("PE    ELF    MACH-O    APK    REPO", MUTED)),
            )
            .child(
                col()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(LINE))
                    .gap_4()
                    .child(
                        row().gap_1().items_end().children(
                            [16., 32., 50., 26., 44., 32., 16.]
                                .map(|h| div().w(px(5.)).h(px(h)).bg(rgb(CYAN))),
                        ),
                    )
                    .child(div().text_size(px(30.)).child("Drop a file or folder"))
                    .child(label("Static inspection   /   No target execution", MUTED))
                    .child(
                        row()
                            .mt_3()
                            .child(
                                button("Select file", true)
                                    .on_click(cx.listener(|s, _, _, cx| s.pick(false, cx))),
                            )
                            .child(
                                button("Select folder", false)
                                    .on_click(cx.listener(|s, _, _, cx| s.pick(true, cx))),
                            ),
                    ),
            )
            .child(label("02    /    RECENT IN THIS SESSION", MUTED))
            .when(self.recent.is_empty(), |d| {
                d.child(label("No scans yet.", MUTED))
            })
            .children(self.recent.iter().cloned().map(|p| {
                button(p.display().to_string(), false)
                    .overflow_hidden()
                    .on_click(cx.listener(move |s, _, _, cx| s.start(p.clone(), cx)))
            }))
    }
    fn results(&self, r: &Report, cx: &mut Context<Self>) -> Div {
        let ink = if r.truncated && r.score < 15 {
            WARN
        } else {
            color(r.score)
        };
        let sha = r.sha256.clone();
        let mut body = col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .p_4()
            .child(
                row()
                    .child(label(r.kind.clone(), CYAN))
                    .child(
                        div()
                            .flex_1()
                            .truncate()
                            .text_size(px(22.))
                            .child(r.name.clone()),
                    )
                    .child(
                        button("Run AI analysis", true)
                            .on_click(cx.listener(|s, _, _, cx| s.run(cx))),
                    ),
            )
            .child(
                row()
                    .flex_wrap()
                    .child(label(format!("{}   {:02}/100", r.tier, r.score), ink))
                    .child(meter(r.score as f32 / 100., ink))
                    .child(label(
                        format!(
                            "{} bytes    /    {} files    /    {} observations",
                            r.bytes,
                            r.files,
                            r.facts.len()
                        ),
                        MUTED,
                    )),
            )
            .child(
                row()
                    .child(label(r.sha256.clone(), MUTED).truncate().flex_1())
                    .child(button("Copy SHA-256", false).on_click(cx.listener(
                        move |s, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(sha.clone()));
                            s.status = "SHA-256 copied".into();
                            cx.notify()
                        },
                    ))),
            )
            .when(r.truncated, |d| {
                d.child(label(
                    format!(
                        "PARTIAL SCAN   /   {}",
                        r.limits.iter().cloned().collect::<Vec<_>>().join(", ")
                    ),
                    WARN,
                ))
            })
            .child(
                row()
                    .gap_1()
                    .flex_wrap()
                    .children(TABS.iter().enumerate().map(|(i, t)| {
                        button(*t, self.tab == i).on_click(cx.listener(move |s, _, _, cx| {
                            s.tab = i;
                            s.filter(cx)
                        }))
                    })),
            );
        if self.tab == 4 {
            let raw = r.analyst_dossier();
            let local_json = r.dossier();
            let pretty = serde_json::from_str::<serde_json::Value>(&raw).unwrap();
            body=body.child(row().flex_1().min_h_0()
 .child(col().flex_1().h_full().min_w_0().child(label("UNVERIFIED INTERPRETATION",WARN)).child(div().id("analysis").overflow_y_scroll().flex_1().child(if self.analysis.is_empty(){"Review the outgoing dossier before enabling a provider in Settings. Run AI analysis to request an explanation.".into()}else{self.analysis.clone()})))
 .child(col().flex_1().h_full().min_w_0().child(button(format!("Copy local JSON   /   {} B",local_json.len()),false).on_click(cx.listener(move|s,_,_,cx|{cx.write_to_clipboard(ClipboardItem::new_string(local_json.clone()));s.status="Dossier copied".into();cx.notify()})))
 .child(label("OUTGOING SUMMARY",MUTED)).child(div().id("json").overflow_y_scroll().overflow_x_scroll().flex_1().child(format!("{pretty:#}")))))
        } else {
            body = body
                .child(Input::new(&self.fields[0]))
                .child(div().flex_1().min_h_0().child(DataTable::new(&self.table)))
        }
        body
    }
}
impl Render for Desk {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match &self.report {
            Some(r) => self.results(r, cx),
            None => self.landing(cx),
        };
        col().size_full().gap_0().bg(rgb(0)).text_color(rgb(WHITE)).font_family(if cfg!(windows){"Consolas"}else if cfg!(target_os="macos"){"Menlo"}else{"monospace"}).text_size(px(14.))
 .on_drop(cx.listener(|s,items:&ExternalPaths,_,cx|{if let Some(p)=items.paths().first(){s.start(p.clone(),cx)}}))
 .child(row().px_5().py_3().border_b_1().border_color(rgb(LINE))
 .child(div().w(px(6.)).h(px(23.)).bg(rgb(CYAN))).child(div().text_size(px(22.)).child("SENTINEL"))
 .child(label(" /  STATIC INSPECTOR",MUTED).flex_1())
 .child(label(if self.offline{"OFFLINE"}else{"AI ENABLED"},if self.offline{CYAN}else{WARN}))
 .when(self.report.is_some(),|d|d.child(button("New scan",false).on_click(cx.listener(|s,_,w,cx|{if !s.busy{s.report=None;s.status.clear();s.fields[0].update(cx,|f,cx|f.set_value("",w,cx));s.fields[4].update(cx,|f,cx|f.set_value("",w,cx));cx.notify()}}))))
 .child(button("Settings",self.settings).on_click(cx.listener(|s,_,_,cx|{s.settings = !s.settings;cx.notify()}))))
 .when(!self.status.is_empty(),|d|d.child(label(self.status.clone(),WARN).px_5().pt_2()))
 .child(div().flex().flex_1().min_h_0().child(content).when(self.settings,|d|d.child(self.drawer(cx))))
 .child(row().px_5().py_3().border_t_1().border_color(rgb(LINE)).child(label("Static evidence only. A low score cannot establish safety. Keep your antivirus and sandbox protections.",MUTED)))
    }
}
fn main() {
    sentinel_core::worker::dispatch();
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
            gpui_kit::init(cx);
            Theme::change(ThemeMode::Dark, None, cx);
            let theme = Theme::global_mut(cx);
            theme.radius = px(0.);
            theme.radius_lg = px(0.);
            theme.font_family = if cfg!(windows) {
                "Consolas"
            } else if cfg!(target_os = "macos") {
                "Menlo"
            } else {
                "monospace"
            }
            .into();
            let c = &mut theme.colors;
            c.background = rgb(PANEL).into();
            c.foreground = rgb(WHITE).into();
            c.table = rgb(0).into();
            c.table_head = rgb(PANEL).into();
            c.table_head_foreground = rgb(MUTED).into();
            c.table_row_border = rgb(LINE).into();
            c.table_hover = rgb(0x191919).into();
            c.table_active = rgb(0x232323).into();
            c.table_active_border = rgb(CYAN).into();
            c.border = rgb(LINE).into();
            c.ring = rgb(CYAN).into();

            let opts = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(1160.), px(760.)),
                    cx,
                ))),
                window_min_size: Some(size(px(890.), px(640.))),
                titlebar: Some(TitlebarOptions {
                    title: Some("SENTINEL".into()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            gpui_kit::open_window(opts, cx, |w, cx| cx.new(|cx| Desk::new(w, cx)))
                .detach_and_log_err(cx);
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit()
                }
            })
            .detach();
            cx.activate(true);
        });
}
