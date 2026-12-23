//! The job queue: extracting, creating, testing, converting, repairing and
//! checksums run one after another on a worker thread, each with progress,
//! speed, time left, pause and cancel. Questions a job needs answered
//! (password, existing file, suspicious size) are sent to the window as
//! [`Ask`] messages and the job waits for the reply.

use crate::checksum::{self, Sums};
use crate::create::{self, CreateOptions, Created};
use crate::extract::{self, Choice, ExtractOptions, Prompt, Report, TestReport};
use crate::formats::{self, OpenOptions};
use crate::model::{ArcError, Control, Entry, Rate};
use crate::passwords::Vault;
use crate::repair::{self, RepairReport};
use crate::safety::Concern;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub enum JobKind {
    Extract {
        archive: PathBuf,
        opts: ExtractOptions,
        delete_after: bool,
        open_after: bool,
    },
    Create {
        target: PathBuf,
        inputs: Vec<PathBuf>,
        opts: CreateOptions,
        email: bool,
    },
    /// Add files to (or remove entries from) an existing archive.
    Change {
        archive: PathBuf,
        inputs: Vec<PathBuf>,
        base: Option<String>,
        remove: Vec<String>,
        opts: CreateOptions,
        password: Option<String>,
    },
    Test {
        archive: PathBuf,
        password: Option<String>,
    },
    Convert {
        src: PathBuf,
        target: PathBuf,
        opts: CreateOptions,
        password: Option<String>,
        delete_after: bool,
    },
    Repair {
        src: PathBuf,
        output: PathBuf,
    },
    Checksum {
        files: Vec<PathBuf>,
    },
}

impl JobKind {
    pub fn title(&self) -> String {
        let name = |p: &Path| crate::util::file_name(p);
        match self {
            JobKind::Extract { archive, .. } => format!("Extract {}", name(archive)),
            JobKind::Create { target, .. } => format!("Create {}", name(target)),
            JobKind::Change { archive, inputs, remove, .. } => {
                if remove.is_empty() {
                    format!("Add {} item{} to {}", inputs.len(), if inputs.len() == 1 { "" } else { "s" }, name(archive))
                } else {
                    format!("Remove {} item{} from {}", remove.len(), if remove.len() == 1 { "" } else { "s" }, name(archive))
                }
            }
            JobKind::Test { archive, .. } => format!("Test {}", name(archive)),
            JobKind::Convert { src, target, .. } => format!("Convert {} to {}", name(src), name(target)),
            JobKind::Repair { src, .. } => format!("Repair {}", name(src)),
            JobKind::Checksum { files } => {
                if files.len() == 1 {
                    format!("Checksums of {}", name(&files[0]))
                } else {
                    format!("Checksums of {} files", files.len())
                }
            }
        }
    }

    /// The archive the job reads, if any (for the password memory).
    pub fn archive(&self) -> Option<&Path> {
        match self {
            JobKind::Extract { archive, .. } | JobKind::Test { archive, .. } | JobKind::Change { archive, .. } => {
                Some(archive)
            }
            JobKind::Convert { src, .. } | JobKind::Repair { src, .. } => Some(src),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub enum JobResult {
    Extracted(Report),
    Created(Created),
    Changed(Created),
    Tested(TestReport),
    Repaired(RepairReport),
    Sums(Vec<Sums>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum JobState {
    Queued,
    Running,
    Done,
    Failed(String),
    Cancelled,
}

impl JobState {
    pub fn finished(&self) -> bool {
        matches!(self, JobState::Done | JobState::Failed(_) | JobState::Cancelled)
    }
}

/// What the window shows of a job.
#[derive(Clone, Debug)]
pub struct JobView {
    pub id: u64,
    pub title: String,
    pub current: String,
    pub state: JobState,
    pub paused: bool,
    pub fraction: f32,
    pub done: u64,
    pub total: u64,
    pub files: u64,
    pub speed: f64,
    pub eta: Option<f64>,
    pub elapsed: f64,
    pub result: Option<JobResult>,
    pub kind: JobKind,
}

impl JobView {
    /// One line about the outcome.
    pub fn outcome(&self) -> String {
        match (&self.state, &self.result) {
            (JobState::Failed(e), _) => e.clone(),
            (JobState::Cancelled, _) => "Cancelled.".into(),
            (JobState::Done, Some(JobResult::Extracted(r))) => format!("Extracted {}", r.summary()),
            (JobState::Done, Some(JobResult::Created(c))) => {
                let ratio = if c.bytes_in > 0 {
                    format!(" ({:.0}% of the original)", c.bytes_out as f64 * 100.0 / c.bytes_in as f64)
                } else {
                    String::new()
                };
                let left = left_out(c);
                let parts = if c.files.len() > 1 { format!(" in {} parts", c.files.len()) } else { String::new() };
                format!("{} item{} packed into {}{parts}{ratio}{left}", c.items, if c.items == 1 { "" } else { "s" }, crate::util::human_size(c.bytes_out))
            }
            (JobState::Done, Some(JobResult::Changed(c))) => format!("The archive was updated{}.", left_out(c)),
            (JobState::Done, Some(JobResult::Tested(t))) => {
                if t.ok() {
                    format!("No errors: {} files checked ({})", t.files, crate::util::human_size(t.bytes))
                } else {
                    format!("{} problem{} found, {} files fine", t.failed.len(), if t.failed.len() == 1 { "" } else { "s" }, t.files)
                }
            }
            (JobState::Done, Some(JobResult::Repaired(r))) => format!(
                "Rescued {} file{}, {} lost",
                r.recovered.len(),
                if r.recovered.len() == 1 { "" } else { "s" },
                r.lost.len()
            ),
            (JobState::Done, Some(JobResult::Sums(s))) => format!("{} file{} hashed", s.len(), if s.len() == 1 { "" } else { "s" }),
            (JobState::Done, None) => "Done.".into(),
            (JobState::Queued, _) => "Waiting…".into(),
            (JobState::Running, _) => self.current.clone(),
        }
    }

    pub fn is_problem(&self) -> bool {
        match (&self.state, &self.result) {
            (JobState::Failed(_), _) => true,
            (_, Some(JobResult::Tested(t))) => !t.ok(),
            (_, Some(JobResult::Created(c) | JobResult::Changed(c))) => !c.skipped.is_empty(),
            (_, Some(JobResult::Extracted(r))) => !r.errors.is_empty() || !r.blocked.is_empty(),
            _ => false,
        }
    }
}

fn left_out(c: &Created) -> String {
    if c.skipped.is_empty() {
        String::new()
    } else {
        format!(", {} left out", c.skipped.len())
    }
}

/// A question for the window.
pub enum Ask {
    Password {
        archive: PathBuf,
        wrong: bool,
        /// Set (before replying) when the password should be remembered.
        keep: Arc<AtomicBool>,
        reply: Sender<Option<String>>,
    },
    Collision {
        target: PathBuf,
        entry: Entry,
        reply: Sender<(Choice, bool)>,
    },
    Risks {
        concerns: Vec<Concern>,
        reply: Sender<bool>,
    },
}

/// The prompt a job uses: saved passwords first (when allowed), then the window.
pub struct AskPrompt {
    tx: Sender<Ask>,
    wake: Arc<dyn Fn() + Send + Sync>,
    saved: Vec<String>,
    next_saved: Mutex<usize>,
    typed: AtomicBool,
    keep: Arc<AtomicBool>,
    ctl: Control,
}

impl AskPrompt {
    pub fn new(tx: Sender<Ask>, wake: Arc<dyn Fn() + Send + Sync>, saved: Vec<String>, ctl: Control) -> AskPrompt {
        AskPrompt {
            tx,
            wake,
            saved,
            next_saved: Mutex::new(0),
            typed: AtomicBool::new(false),
            keep: Arc::new(AtomicBool::new(false)),
            ctl,
        }
    }

    fn wait<T>(&self, rx: Receiver<T>, fallback: T) -> T {
        loop {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(v) => return v,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return fallback,
                Err(_) if self.ctl.is_cancelled() => return fallback,
                Err(_) => {}
            }
        }
    }
}

impl Prompt for AskPrompt {
    fn password(&self, archive: &Path, wrong: bool) -> Option<String> {
        {
            let mut n = self.next_saved.lock().unwrap();
            if *n < self.saved.len() {
                *n += 1;
                return Some(self.saved[*n - 1].clone());
            }
        }
        let (tx, rx) = channel();
        // When only saved passwords failed so far, the user has not typed
        // anything wrong yet.
        let tried_saved = !self.saved.is_empty();
        let wrong = wrong && !(tried_saved && !self.typed.swap(true, Ordering::Relaxed));
        let _ = self.tx.send(Ask::Password {
            archive: archive.to_path_buf(),
            wrong,
            keep: self.keep.clone(),
            reply: tx,
        });
        (self.wake)();
        self.wait(rx, None)
    }

    fn keep_password(&self) -> bool {
        self.keep.load(Ordering::SeqCst)
    }

    fn collision(&self, target: &Path, entry: &Entry) -> (Choice, bool) {
        let (tx, rx) = channel();
        let _ = self.tx.send(Ask::Collision {
            target: target.to_path_buf(),
            entry: entry.clone(),
            reply: tx,
        });
        (self.wake)();
        self.wait(rx, (Choice::Cancel, true))
    }

    fn risks(&self, concerns: &[Concern]) -> bool {
        let (tx, rx) = channel();
        let _ = self.tx.send(Ask::Risks {
            concerns: concerns.to_vec(),
            reply: tx,
        });
        (self.wake)();
        self.wait(rx, false)
    }
}

struct Slot {
    id: u64,
    kind: JobKind,
    ctl: Control,
    state: JobState,
    rate: Rate,
    started: Option<Instant>,
    ended: Option<Instant>,
    result: Option<JobResult>,
}

/// Password memory settings for jobs.
#[derive(Clone, Default)]
pub struct PasswordPolicy {
    pub remember: bool,
    pub try_saved: bool,
    pub dir: PathBuf,
}

pub struct Queue {
    slots: Arc<Mutex<Vec<Slot>>>,
    pending: Arc<Mutex<VecDeque<u64>>>,
    next_id: u64,
    ask_tx: Sender<Ask>,
    wake: Arc<dyn Fn() + Send + Sync>,
    pub policy: Arc<Mutex<PasswordPolicy>>,
    /// A worker thread is running (changed only while `pending` is locked).
    working: Arc<AtomicBool>,
    /// Ids that finished since the window last looked.
    finished: Arc<Mutex<Vec<u64>>>,
}

impl Queue {
    pub fn new(ask_tx: Sender<Ask>, wake: Arc<dyn Fn() + Send + Sync>) -> Queue {
        Queue {
            slots: Arc::new(Mutex::new(Vec::new())),
            pending: Arc::new(Mutex::new(VecDeque::new())),
            next_id: 1,
            ask_tx,
            wake,
            policy: Arc::new(Mutex::new(PasswordPolicy::default())),
            working: Arc::new(AtomicBool::new(false)),
            finished: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn push(&mut self, kind: JobKind) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.slots.lock().unwrap().push(Slot {
            id,
            kind,
            ctl: Control::new(),
            state: JobState::Queued,
            rate: Rate::new(),
            started: None,
            ended: None,
            result: None,
        });
        let idle = {
            let mut p = self.pending.lock().unwrap();
            p.push_back(id);
            !self.working.swap(true, Ordering::SeqCst)
        };
        if idle {
            self.start_worker();
        }
        id
    }

    fn start_worker(&mut self) {
        let working = self.working.clone();
        let slots = self.slots.clone();
        let pending = self.pending.clone();
        let tx = self.ask_tx.clone();
        let wake = self.wake.clone();
        let policy = self.policy.clone();
        let finished = self.finished.clone();
        std::thread::spawn(move || loop {
            let id = {
                let mut p = pending.lock().unwrap();
                match p.pop_front() {
                    Some(id) => id,
                    None => {
                        // Under the same lock as `push`, so a job added now
                        // starts a new worker instead of waiting for ever.
                        working.store(false, Ordering::SeqCst);
                        return;
                    }
                }
            };
            let (kind, ctl) = {
                let mut s = slots.lock().unwrap();
                let Some(slot) = s.iter_mut().find(|x| x.id == id) else {
                    continue;
                };
                if slot.state != JobState::Queued {
                    continue;
                }
                slot.state = JobState::Running;
                slot.started = Some(Instant::now());
                (slot.kind.clone(), slot.ctl.clone())
            };
            wake();
            let pol = policy.lock().unwrap().clone();
            let saved = if pol.try_saved && kind.archive().is_some() {
                Vault::load(&pol.dir).passwords()
            } else {
                Vec::new()
            };
            let prompt = AskPrompt::new(tx.clone(), wake.clone(), saved, ctl.clone());
            // A bug in one job must not leave it "running" for ever and
            // block the ones behind it.
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&kind, &prompt, &ctl, &pol)))
                .unwrap_or_else(|_| Err(ArcError::Other("The job stopped because of an internal error.".into())));
            {
                let mut s = slots.lock().unwrap();
                if let Some(slot) = s.iter_mut().find(|x| x.id == id) {
                    slot.ended = Some(Instant::now());
                    match outcome {
                        Ok(r) => {
                            slot.state = JobState::Done;
                            slot.result = Some(r);
                        }
                        Err(ArcError::Cancelled) => slot.state = JobState::Cancelled,
                        Err(e) => slot.state = JobState::Failed(e.to_string()),
                    }
                }
            }
            finished.lock().unwrap().push(id);
            wake();
        });
    }

    pub fn control(&self, id: u64) -> Option<Control> {
        self.slots.lock().unwrap().iter().find(|s| s.id == id).map(|s| s.ctl.clone())
    }

    pub fn cancel(&self, id: u64) {
        let mut s = self.slots.lock().unwrap();
        if let Some(slot) = s.iter_mut().find(|x| x.id == id) {
            slot.ctl.cancel();
            if slot.state == JobState::Queued {
                slot.state = JobState::Cancelled;
                slot.ended = Some(Instant::now());
            }
        }
    }

    pub fn set_paused(&self, id: u64, paused: bool) {
        if let Some(c) = self.control(id) {
            c.set_paused(paused);
        }
    }

    /// Stops everything (the window is closing).
    pub fn cancel_all(&self) {
        let ids: Vec<u64> = self.slots.lock().unwrap().iter().filter(|s| !s.state.finished()).map(|s| s.id).collect();
        for id in ids {
            self.cancel(id);
        }
    }

    /// Removes finished jobs from the list.
    pub fn clear_finished(&self) {
        self.slots.lock().unwrap().retain(|s| !s.state.finished());
    }

    pub fn busy(&self) -> bool {
        self.slots.lock().unwrap().iter().any(|s| !s.state.finished())
    }

    /// Jobs that finished since the last call.
    pub fn take_finished(&self) -> Vec<u64> {
        std::mem::take(&mut *self.finished.lock().unwrap())
    }

    pub fn snapshot(&self) -> Vec<JobView> {
        let mut s = self.slots.lock().unwrap();
        s.iter_mut()
            .map(|slot| {
                let paused = slot.ctl.is_paused();
                if slot.state == JobState::Running {
                    slot.rate.sample(slot.ctl.done(), paused);
                }
                let end = slot.ended.unwrap_or_else(Instant::now);
                JobView {
                    id: slot.id,
                    title: slot.kind.title(),
                    current: slot.ctl.current(),
                    state: slot.state.clone(),
                    paused,
                    fraction: if slot.state == JobState::Done { 1.0 } else { slot.ctl.fraction() },
                    done: slot.ctl.done(),
                    total: slot.ctl.total(),
                    files: slot.ctl.files(),
                    speed: slot.rate.speed(),
                    eta: slot.rate.eta(slot.ctl.done(), slot.ctl.total()),
                    elapsed: slot.started.map(|s| (end - s).as_secs_f64()).unwrap_or(0.0),
                    result: slot.result.clone(),
                    kind: slot.kind.clone(),
                }
            })
            .collect()
    }
}

/// After a password worked: saves it when the user ticked "Remember", and
/// counts the use of one that is saved already.
pub fn remember(pol: &PasswordPolicy, keep: bool, password: &Option<String>, archive: &Path) {
    let Some(pw) = password else { return };
    if !(pol.remember && keep) && !pol.try_saved {
        return;
    }
    let mut v = Vault::load(&pol.dir);
    if ((pol.remember && keep) || v.contains(pw)) && v.remember(pw, &crate::util::file_name(archive)).is_ok() {
        let _ = v.save(&pol.dir);
    }
}

/// Runs one job to the end (also used by the command line).
pub fn run(kind: &JobKind, prompt: &dyn Prompt, ctl: &Control, pol: &PasswordPolicy) -> Result<JobResult, ArcError> {
    match kind {
        JobKind::Extract { archive, opts, delete_after, open_after } => {
            let mut reader = open_archive(archive, opts.password.clone(), opts.codepage, prompt)?;
            let mut o = opts.clone();
            if o.password.is_none() {
                o.password = reader.1.clone();
            }
            let rep = extract::extract(reader.0.as_mut(), &o, prompt, ctl)?;
            remember(pol, prompt.keep_password(), &rep.password, archive);
            let volumes = reader.0.info().volumes.clone();
            drop(reader);
            if *delete_after && extract::complete(&rep, &o) {
                let _ = crate::sys::recycle(&volumes);
            }
            if *open_after {
                let _ = crate::sys::open(&rep.dest.to_string_lossy());
            }
            Ok(JobResult::Extracted(rep))
        }
        JobKind::Create { target, inputs, opts, email } => {
            let (items, skipped) = create::plan(inputs, opts)?;
            if items.is_empty() {
                return Err(ArcError::Other("Nothing to pack (everything was excluded).".into()));
            }
            let mut made = create::create(target, &items, opts, ctl)?;
            made.skipped.extend(skipped);
            if *email {
                if let Err(e) = crate::shell::email_file(&made.files[0]) {
                    let _ = crate::sys::show_in_explorer(&made.files[0]);
                    made.skipped.push(e);
                }
            }
            Ok(JobResult::Created(made))
        }
        JobKind::Change { archive, inputs, base, remove, opts, password } => {
            let (items, skipped) = create::plan(inputs, opts)?;
            if items.is_empty() && remove.is_empty() {
                return Err(ArcError::Other("Nothing to add (everything was excluded).".into()));
            }
            let (mut reader, mut pw) = open_archive(archive, password.clone(), opts.names_codepage, prompt)?;
            // What is added to a protected zip must be protected too: ask
            // for (and check) its password first.
            let info = reader.info();
            if info.format == Some(crate::model::Format::Zip) && info.any_encrypted() && !items.is_empty() && opts.password.is_none() {
                let ids: Vec<usize> = info.entries.iter().map(|e| e.id).collect();
                let scratch = crate::sys::work_dir("check");
                let checked = extract::settle_password(reader.as_mut(), &ids, pw, prompt, &scratch);
                let _ = std::fs::remove_dir_all(&scratch);
                pw = checked?;
            }
            drop(reader);
            let mut made = crate::update::rewrite(archive, &items, base.as_deref(), remove, opts, pw, prompt, ctl)?;
            made.skipped.extend(skipped);
            Ok(JobResult::Changed(made))
        }
        JobKind::Test { archive, password } => {
            let mut reader = open_with_password(archive, password.clone(), prompt)?;
            let pw = password.clone().or(reader.1.clone());
            let rep = extract::test(reader.0.as_mut(), pw, prompt, ctl)?;
            remember(pol, prompt.keep_password(), &rep.password, archive);
            Ok(JobResult::Tested(rep))
        }
        JobKind::Convert { src, target, opts, password, delete_after } => {
            let pw = match password {
                Some(p) => Some(p.clone()),
                None => open_with_password(src, None, prompt)?.1,
            };
            let made = crate::convert::convert(src, target, opts, pw, prompt, ctl)?;
            // Only when every item made it into the new archive.
            if *delete_after && made.skipped.is_empty() {
                let (vols, _) = crate::multivol::volumes_for(src);
                let _ = crate::sys::recycle(&vols);
            }
            Ok(JobResult::Created(made))
        }
        JobKind::Repair { src, output } => Ok(JobResult::Repaired(repair::repair_zip(src, output, ctl)?)),
        JobKind::Checksum { files } => {
            let total: u64 = files.iter().filter_map(|f| std::fs::metadata(f).ok()).map(|m| m.len()).sum();
            ctl.set_total(total);
            let mut out = Vec::new();
            for f in files {
                ctl.set_current(&crate::util::file_name(f));
                out.push(checksum::of_file(f, ctl)?);
                ctl.file_done();
            }
            Ok(JobResult::Sums(out))
        }
    }
}

/// Opens an archive, asking for the password when its names are encrypted.
/// Returns the reader and the password that opened it.
pub fn open_with_password(
    archive: &Path,
    given: Option<String>,
    prompt: &dyn Prompt,
) -> Result<(Box<dyn formats::Reader>, Option<String>), ArcError> {
    open_archive(archive, given, None, prompt)
}

/// [`open_with_password`] with a code page for legacy names.
pub fn open_archive(
    archive: &Path,
    given: Option<String>,
    codepage: Option<u32>,
    prompt: &dyn Prompt,
) -> Result<(Box<dyn formats::Reader>, Option<String>), ArcError> {
    let mut pw = given;
    let mut wrong = false;
    // More tries than anyone types, so all saved passwords get their turn.
    for _ in 0..1000 {
        match formats::open(archive, &OpenOptions { password: pw.clone(), codepage }) {
            Ok(r) => return Ok((r, pw)),
            Err(ArcError::NeedPassword) | Err(ArcError::WrongPassword) => {
                if pw.is_some() {
                    wrong = true;
                }
                pw = prompt.password(archive, wrong);
                if pw.is_none() {
                    return Err(if wrong { ArcError::WrongPassword } else { ArcError::NeedPassword });
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(ArcError::WrongPassword)
}
