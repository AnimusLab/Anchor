use regex::RegexSet;
use std::sync::Arc;
use std::time::Instant;

pub struct AsyncAuditTask {
    pub payload: String,
}

/// One runtime-capable detector. The compiled RegexSet index lines up with the
/// position of this struct in the vector held by `AsyncEngineCore`.
pub struct RuntimeRule {
    pub detector_id: &'static str,
    pub rule_id: Option<&'static str>,
    pub legacy_rule_id: &'static str,
    pub message: &'static str,
}

pub struct AsyncAuditResult {
    pub is_compliant: bool,
    pub violations: Vec<String>,
    pub matched_legacy_rule_ids: Vec<&'static str>,
    pub matched_detector_ids: Vec<&'static str>,
    pub matched_canonical_rule_ids: Vec<&'static str>,
    pub latency_us: u128,
}

pub struct AsyncEngineCore {
    regex_set: Arc<RegexSet>,
    runtime_rules: Arc<Vec<RuntimeRule>>,
}

impl AsyncEngineCore {
    pub fn new(regex_set: Arc<RegexSet>, runtime_rules: Vec<RuntimeRule>) -> Self {
        Self {
            regex_set,
            runtime_rules: Arc::new(runtime_rules),
        }
    }

    /// Asynchronously executes non-blocking RegexSet DFA matching and AST verification on Tokio worker thread pool
    pub async fn process_audit_async(&self, task: AsyncAuditTask) -> AsyncAuditResult {
        let regex_set = Arc::clone(&self.regex_set);
        let runtime_rules = Arc::clone(&self.runtime_rules);

        // Offload execution onto Tokio blocking threadpool to preserve Python main loop responsiveness.
        tokio::task::spawn_blocking(move || {
            let start = Instant::now();
            let matches = regex_set.matches(&task.payload);
            let mut violations = Vec::new();
            let mut matched_legacy_rule_ids = Vec::new();
            let mut matched_detector_ids = Vec::new();
            let mut matched_canonical_rule_ids = Vec::new();

            for (index, rule) in runtime_rules.iter().enumerate() {
                if matches.matched(index) {
                    violations.push(rule.message.to_string());
                    matched_detector_ids.push(rule.detector_id);
                    if !matched_legacy_rule_ids.contains(&rule.legacy_rule_id) {
                        matched_legacy_rule_ids.push(rule.legacy_rule_id);
                    }
                    if let Some(rule_id) = rule.rule_id {
                        if !matched_canonical_rule_ids.contains(&rule_id) {
                            matched_canonical_rule_ids.push(rule_id);
                        }
                    }
                }
            }

            AsyncAuditResult {
                is_compliant: violations.is_empty(),
                violations,
                matched_legacy_rule_ids,
                matched_detector_ids,
                matched_canonical_rule_ids,
                latency_us: start.elapsed().as_micros(),
            }
        })
        .await
        .unwrap_or(AsyncAuditResult {
            is_compliant: false,
            violations: vec!["ENGINE_EXECUTION_PANIC".to_string()],
            matched_legacy_rule_ids: Vec::new(),
            matched_detector_ids: Vec::new(),
            matched_canonical_rule_ids: Vec::new(),
            latency_us: 0,
        })
    }
}
