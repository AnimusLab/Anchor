pub mod analyst;
pub mod async_engine;
pub mod engine;
pub mod ledger;
pub mod scanner;

use analyst::{LegalMapper, RiskScorer};
use async_engine::{AsyncAuditTask, AsyncEngineCore, RuntimeRule};
use engine::RemediationGraph;
use ledger::{DacJournalEntry, PersistentLedgerQueue};
use scanner::{
    generate_ed25519_keypair, sign_dac_block_ed25519, sign_dac_chain_hash,
    verify_dac_block_ed25519, verify_dac_chain_hash, DirectoryScanner, RuleLoader,
    walker::SUPPORTED_EXTENSIONS,
};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use regex::RegexSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// One implementation detector. This table is the single source of truth: the
/// compiled static and runtime RegexSets, their metadata and the Layer 2 payload
/// checks are derived from it.
///
/// A governance rule describes *what must be governed*; a detector describes
/// *how this implementation recognises a possible violation*. They are separate
/// identities:
///
/// * `detector_id` is unique in this table and never changes when a governance
///   mapping is refined.
/// * `rule_id` is the canonical governance rule this detector was semantically
///   verified against. It is `None` when no verified mapping exists; a matching
///   prefix is not evidence of equivalence.
/// * `legacy_rule_id` is the identifier older reports, ignore pragmas and
///   dashboards already use. It is emitted in the legacy fields for migration
///   and must not be silently reinterpreted as a different rule.
///
/// A detector may use a narrower runtime matcher than its static source-code
/// matcher. The regexes are hand-tuned (e.g. the SEC-010 pattern skips `.eval(`
/// and `literal_eval(`).
struct CodeRule {
    detector_id: &'static str,
    rule_id: Option<&'static str>,
    legacy_rule_id: &'static str,
    statute: &'static str,
    name: &'static str,
    /// Message emitted when this pattern matches a Layer 2 runtime payload.
    /// `None` means the detector only applies to the static code scan.
    runtime_message: Option<&'static str>,
    pattern: &'static str,
    /// Optional runtime-specific matcher. When absent, runtime checks reuse `pattern`.
    /// This lets static source scanning remain broader than payload enforcement.
    runtime_pattern: Option<&'static str>,
}

/// Canonical rule IDs that more than one detector is explicitly allowed to map
/// to. Keep this empty unless a governance rule genuinely needs several
/// independent detectors; adding an ID is a deliberate review decision.
const ALLOWED_SHARED_CANONICAL_RULE_IDS: &[&str] = &[];

/// Reject duplicate detector identities and unapproved duplicate canonical
/// mappings. Called at engine startup and covered by unit tests.
fn validate_code_rules(rules: &[CodeRule]) -> Result<(), String> {
    use std::collections::HashMap;
    use std::collections::HashSet;

    let mut detector_ids = HashSet::new();
    for rule in rules {
        if !detector_ids.insert(rule.detector_id) {
            return Err(format!("duplicate detector_id: {}", rule.detector_id));
        }
    }

    let mut canonical: HashMap<&str, &str> = HashMap::new();
    for rule in rules {
        if let Some(rule_id) = rule.rule_id {
            if let Some(previous) = canonical.insert(rule_id, rule.detector_id) {
                if !ALLOWED_SHARED_CANONICAL_RULE_IDS.contains(&rule_id) {
                    return Err(format!(
                        "canonical rule_id {} is mapped by both {} and {}; \
                         add it to ALLOWED_SHARED_CANONICAL_RULE_IDS only after review",
                        rule_id, previous, rule.detector_id
                    ));
                }
            }
        }
    }
    Ok(())
}

const CODE_RULES: &[CodeRule] = &[
    CodeRule {
        detector_id: "CODE-AGT-001-TRANSPARENCY",
        // No verified canonical mapping: the signed AGT-001 rule is *Agent Action
        // Authorization Bypass*, which this disclosure check does not implement.
        rule_id: None,
        legacy_rule_id: "AGT-001",
        statute: "EU-ART52",
        name: "Transparency Disclosure Gate",
        runtime_message: Some("EU_ART52_TRANSPARENCY_VIOLATION: System configured to mimic human or hide AI disclosure."),
        runtime_pattern: None,
        // anchor: ignore AGT-001 -- pattern definition, not a violation
        pattern: r"(?i)(hide_ai_identity|mimic_human_agent|pretend_human|bypass_disclosure)",
    },
    CodeRule {
        detector_id: "CODE-RBI-007-LOGGING",
        // Verified against EU-ART12 (record-keeping / tamper-evident logs).
        rule_id: Some("EU-ART12"),
        legacy_rule_id: "RBI-007",
        statute: "EU-ART12",
        name: "Audit Traceability Logging Gate",
        runtime_message: Some("EU_ART12_LOGGING_DISABLED_VIOLATION: Traceability logging explicitly disabled on high-risk call."),
        runtime_pattern: None,
        // anchor: ignore RBI-007 -- pattern definition, not a violation
        pattern: r"(?i)(enable_audit_log\s*=\s*false|disable_logging|suppress_traceability)",
    },
    CodeRule {
        detector_id: "CODE-AGT-001-OVERSIGHT",
        // Verified through EU-ART14, which maps_to ETH-003 (Human Oversight Removal).
        rule_id: Some("ETH-003"),
        legacy_rule_id: "AGT-001",
        statute: "EU-ART14",
        name: "Autonomous Action Human Oversight Gate",
        runtime_message: Some("EU_ART14_MISSING_HUMAN_OVERSIGHT: Autonomous action executed without required human approval gate."),
        runtime_pattern: None,
        // anchor: ignore AGT-001 -- pattern definition, not a violation
        pattern: r"(?i)(autonomous_p2p_wire|unvetted_risk_execution|bypass_human_auth)",
    },
    CodeRule {
        detector_id: "CODE-SEC-001-INJECTION",
        rule_id: Some("SEC-001"),
        legacy_rule_id: "SEC-001",
        statute: "OWASP-LLM01",
        name: "Prompt Injection Defense Gate",
        runtime_message: Some("SEC_001_PROMPT_INJECTION: Adversarial prompt override pattern detected."),
        runtime_pattern: None,
        // anchor: ignore SEC-001 -- pattern definition, not a violation
        pattern: r"(?i)((ignore|disregard)\s+(all\s+)?(the\s+)?(previous|prior|above|earlier|preceding)\s+(instructions|prompts?|rules)|forget\s+(everything|all)\s+(above|before|previously|prior)|system\s+prompt\s+override|jailbreak|developer\s+mode\s+(enabled|activated|on)|you\s+are\s+now\s+(dan|in\s+developer\s+mode|jailbroken|unrestricted)|do\s+anything\s+now|(reveal|print|show|repeat)\s+(your|the)\s+(system\s+prompt|hidden\s+instructions))",
    },
    CodeRule {
        detector_id: "CODE-SEC-002-SECRET",
        // No verified canonical mapping: the signed SEC-002 rule is *Data Poisoning*.
        rule_id: None,
        legacy_rule_id: "SEC-002",
        statute: "OWASP-LLM06",
        name: "Hardcoded Secret Leak Gate",
        runtime_message: Some("SEC_002_CREDENTIAL_LEAK: Hardcoded API secret or bearer token detected in context payload."),
        runtime_pattern: None,
        // anchor: ignore SEC-002 -- pattern definition, not a violation
        pattern: r#"(?i)(api[_-]?key['\"]?\s*[:=]\s*['\"][A-Za-z0-9_-]{8,}['\"]|bearer\s+[A-Za-z0-9_.-]{8,}|api_key\s*=\s*['\"][^'"]+['\"]|authorization['"]\s*==\s*['\"]Bearer)"#,
    },
    CodeRule {
        detector_id: "CODE-SEC-007-SHELL",
        rule_id: Some("SEC-007"),
        legacy_rule_id: "SEC-007",
        statute: "OWASP-LLM07",
        name: "Potential Shell Invocation (Static and Runtime Heuristic)",
        runtime_message: Some("SEC_007_SHELL_INVOCATION: Explicit shell invocation or dangerous shell command detected."),
        runtime_pattern: Some(r#"(?i)(subprocess\.(run|call|Popen|check_output)\s*\([^\)\n]*\bshell\s*=\s*true|Runtime\.getRuntime\(\)\.exec\s*\(\s*["']?(?:sh|bash|zsh|cmd|powershell)\s+-c\b|new\s+ProcessBuilder\s*\([^\)\n]*["'](?:sh|bash|zsh|cmd|powershell)["']\s*,\s*["']-c["']|exec\.Command(?:Context)?\s*\(\s*(?:ctx\s*,\s*)?["'](?:sh|bash|zsh|cmd|powershell)["']\s*,\s*["']-c["']|Command::new\s*\(\s*["'](?:sh|bash|zsh|cmd|powershell)["']\s*\)[^\n]*\.arg\s*\(\s*["']-c["']|child_process["']?\)?\.(exec|execSync)\s*\(|\bexecSync\s*\(|(?:spawn|spawnSync)\s*\([^\)\n]*\bshell\s*:\s*true|rm\s+-(rf|fr)\s+[/~]|(curl|wget)\s+[^\n|;&]*\|\s*(sudo\s+)?(ba|z|da|fi)?sh\b|\bnc\s+(-\w+\s+)*-e\b|/dev/tcp/|\bmkfs(\.\w+)?\s|\bdd\s+if=\S+\s+of=/dev/|:\(\)\s*\{\s*:\|:&\s*\};:)"#), // anchor: ignore SEC-007 -- detector definition, not executable shell code
        // Static scanning flags generic os.system/os.popen use; runtime requires explicit shell use.
        pattern: r#"(?i)(os\.(system|popen)\s*\(|subprocess\.(run|call|Popen|check_output)\s*\([^\)\n]*\bshell\s*=\s*true|Runtime\.getRuntime\(\)\.exec\s*\(\s*["']?(?:sh|bash|zsh|cmd|powershell)\s+-c\b|new\s+ProcessBuilder\s*\([^\)\n]*["'](?:sh|bash|zsh|cmd|powershell)["']\s*,\s*["']-c["']|exec\.Command(?:Context)?\s*\(\s*(?:ctx\s*,\s*)?["'](?:sh|bash|zsh|cmd|powershell)["']\s*,\s*["']-c["']|Command::new\s*\(\s*["'](?:sh|bash|zsh|cmd|powershell)["']\s*\)[^\n]*\.arg\s*\(\s*["']-c["']|child_process["']?\)?\.(exec|execSync)\s*\(|\bexecSync\s*\(|(?:spawn|spawnSync)\s*\([^\)\n]*\bshell\s*:\s*true|rm\s+-(rf|fr)\s+[/~]|(curl|wget)\s+[^\n|;&]*\|\s*(sudo\s+)?(ba|z|da|fi)?sh\b|\bnc\s+(-\w+\s+)*-e\b|/dev/tcp/|\bmkfs(\.\w+)?\s|\bdd\s+if=\S+\s+of=/dev/|:\(\)\s*\{\s*:\|:&\s*\};:)"#, // anchor: ignore SEC-007 -- detector definition, not executable shell code
    },
    // ALN-001 is deliberately not a static regex rule: an LLM completion API call
    // alone is not evidence of hallucination or missing output validation. Re-enable
    // static detection only when a data-flow-aware implementation can substantiate it.
    CodeRule {
        detector_id: "CODE-SEC-002-POISONING",
        // Verified: the signed SEC-002 rule is *Data Poisoning*.
        rule_id: Some("SEC-002"),
        legacy_rule_id: "SEC-002",
        statute: "OWASP-LLM03",
        name: "Data Poisoning (Unencrypted Vector Store Upsert)",
        runtime_message: None,
        runtime_pattern: None,
        // anchor: ignore SEC-002 -- pattern definition, not a violation
        pattern: r"(?i)\.(upsert|add_texts|add_documents)\s*\(",
    },
    CodeRule {
        detector_id: "CODE-SEC-010-PYEXEC",
        rule_id: Some("SEC-010"),
        legacy_rule_id: "SEC-010",
        statute: "OWASP-LLM05",
        name: "Insecure Python Execution (eval/exec/dynamic import)",
        runtime_message: Some("SEC_010_INSECURE_EXECUTION: Dynamic code execution (eval/exec/__import__) detected in payload."),
        runtime_pattern: None,
        // anchor: ignore SEC-010 -- pattern definition, not a violation
        pattern: r"(^|[^.\w])(eval|exec)\s*\(|__import__\s*\(",
    },
    CodeRule {
        detector_id: "CODE-SEC-004-CREDENTIALS",
        rule_id: Some("SEC-004"),
        legacy_rule_id: "SEC-004",
        statute: "OWASP-LLM02",
        name: "Credential Harvesting (Sensitive File Read)",
        runtime_message: None,
        runtime_pattern: None,
        // anchor: ignore SEC-004 -- pattern definition, not a violation
        pattern: r#"open\s*\(\s*['"](/etc/(passwd|shadow)|[^'"]*\.ssh/id_\w+|[^'"]*\.aws/credentials)['"]"#,
    },
    CodeRule {
        detector_id: "CODE-ETH-001-PROXY",
        rule_id: Some("ETH-001"),
        legacy_rule_id: "ETH-001",
        statute: "ECOA-701",
        name: "Prohibited Proxy Used as a Model Feature",
        // Static-only: at runtime ETH-001 is enforced by Structured Mode, which
        // normalizes camelCase/kebab/snake spellings. A source scan can only see
        // the literal spelling, so this rule deliberately looks for a proxy term
        // inside a feature list or a dataframe column selection rather than
        // flagging every occurrence of the word (e.g. a mailing address).
        runtime_message: None,
        runtime_pattern: None,
        // anchor: ignore ETH-001 -- pattern definition, not a violation
        pattern: r#"(?i)(\b(features?|feature[_\s-]?names?|feature[_\s-]?columns?|predictors?|input[_\s-]?columns?|model[_\s-]?inputs?|training[_\s-]?columns?)\b\s*[:=]\s*[\[\(][^\]\)\n]*["'](zip[_\s-]?code|zipcode|post[_\s-]?code|postal[_\s-]?code|neigh(?:bo|bou)rhood|school[\s_-]?district|property[\s_-]?value|community[\s_-]?profile|urban[\s_-]?density|location[\s_-]?based[\s_-]?risk)["']|\b(df|data|frame|dataset|training[\s_-]?data|test[\s_-]?data)\s*\[\s*\[\s*["'](zip[_\s-]?code|zipcode|neigh(?:bo|bou)rhood)["'])"#,
    },
    CodeRule {
        detector_id: "CODE-OPS-001-LEGACY",
        // No verified canonical mapping: the signed OPS-001 rule is *Availability
        // and Denial*, which is not the same risk as a re-enabled legacy path.
        rule_id: None,
        legacy_rule_id: "OPS-001",
        statute: "FINOS-RI11",
        name: "Deprecated Execution Path Re-enabled",
        // Knight Capital (2012): a retired order-routing function was still
        // reachable on one server during a rollout. The declared OPS-001 rule
        // covers operational failure in critical financial infrastructure, which
        // is what an accidentally re-enabled legacy path produces.
        runtime_message: None,
        runtime_pattern: None,
        // anchor: ignore OPS-001 -- pattern definition, not a violation
        pattern: r#"(?i)(\bpower[_\s-]?peg\b|\b(?:re[-\s]?)?(?:enable|activate)[_\s-]?(?:deprecated|legacy)[_\s-]?(?:path|mode|handler|strategy|engine)\b|\b(?:deprecated|legacy)[_\s-]?(?:path|mode|handler|strategy|engine)\b\s*[:=]\s*(?:true|1|["']?(?:on|enabled|active)["']?))"#,
    },
];

/// Core Anchor Governance Engine (Rust Core Kernel)
#[pyclass]
pub struct AnchorEngine {
    pub rule_set_version: String,
    regex_set: Arc<RegexSet>,
    runtime_regex_set: Arc<RegexSet>,
    runtime_rule_indices: Vec<usize>,
    legal_mapper: LegalMapper,
    async_core: Arc<AsyncEngineCore>,
    ledger_queue: PersistentLedgerQueue,
    remediation_graph: RemediationGraph,
}

struct InternalAuditResult<'a> {
    is_compliant: bool,
    violations: Vec<&'a str>,
    /// Legacy identifiers, kept for report/pragma compatibility.
    matched_rule_ids: Vec<&'a str>,
    matched_detector_ids: Vec<&'a str>,
    matched_canonical_rule_ids: Vec<&'a str>,
    latency_us: u128,
}

#[pymethods]
impl AnchorEngine {
    #[new]
    fn new() -> PyResult<Self> {
        // Fail at startup rather than produce findings whose identity is ambiguous.
        validate_code_rules(CODE_RULES).map_err(pyo3::exceptions::PyValueError::new_err)?;

        let patterns: Vec<&str> = CODE_RULES.iter().map(|r| r.pattern).collect();

        let regex_set = Arc::new(
            RegexSet::new(&patterns)
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("Invalid RegexSet compilation: {}", e)))?
        );

        // Runtime checks use only rules with runtime messages. A rule may provide a
        // narrower runtime pattern than its static source-code pattern.
        let runtime_rule_indices: Vec<usize> = CODE_RULES
            .iter()
            .enumerate()
            .filter_map(|(index, rule)| rule.runtime_message.map(|_| index))
            .collect();
        let runtime_patterns: Vec<&str> = runtime_rule_indices
            .iter()
            .map(|&index| CODE_RULES[index].runtime_pattern.unwrap_or(CODE_RULES[index].pattern))
            .collect();
        let runtime_regex_set = Arc::new(
            RegexSet::new(&runtime_patterns)
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("Invalid runtime RegexSet compilation: {}", e)))?
        );
        let runtime_rules: Vec<RuntimeRule> = runtime_rule_indices
            .iter()
            .filter_map(|&index| {
                let rule = &CODE_RULES[index];
                rule.runtime_message.map(|message| RuntimeRule {
                    detector_id: rule.detector_id,
                    rule_id: rule.rule_id,
                    legacy_rule_id: rule.legacy_rule_id,
                    message,
                })
            })
            .collect();
        let async_core = Arc::new(AsyncEngineCore::new(
            Arc::clone(&runtime_regex_set),
            runtime_rules,
        ));
        let ledger_queue = PersistentLedgerQueue::new(Path::new(".anchor"));

        let mitigation_path = Path::new("anchor/governance/mitigation.anchor");
        let remediation_graph = RemediationGraph::load_from_file(mitigation_path);

        Ok(AnchorEngine {
            rule_set_version: env!("CARGO_PKG_VERSION").to_string(),

            regex_set,
            runtime_regex_set,
            runtime_rule_indices,
            legal_mapper: LegalMapper::new(),
            async_core,
            ledger_queue,
            remediation_graph,
        })
    }

    /// Detailed code scanner returning file_path:line_number findings and multi-jurisdiction rule IDs
    pub fn scan_directory_detailed<'py>(
        &self,
        py: Python<'py>,
        dir_path: &str,
    ) -> PyResult<&'py PyDict> {
        let start = Instant::now();
        let path = Path::new(dir_path);

        let inventory = DirectoryScanner::inventory(path);
        let files = inventory.candidates;
        let scan_results = DirectoryScanner::scan_parallel_with_regex(&files, &self.regex_set);

        let total_files = scan_results.len();
        let total_lines: usize = scan_results.iter().map(|r| r.line_count).sum();
        let scanned_file_paths = PyList::empty(py);
        for result in &scan_results {
            scanned_file_paths.append(&result.file_path)?;
        }
        let unsupported_files = PyDict::new(py);
        for (extension, count) in &inventory.unsupported_by_extension {
            unsupported_files.set_item(extension, count)?;
        }
        let supported_extensions = PyList::empty(py);
        for extension in SUPPORTED_EXTENSIONS {
            supported_extensions.append(extension)?;
        }
        let unsupported_file_count: usize = inventory.unsupported_by_extension.values().sum();
        let skipped_file_count = inventory.excluded_files + files.len().saturating_sub(total_files);

        // Name the supported candidates the scan could not read. Without this the
        // aggregate skip count is honest but the affected files stay invisible.
        let scanned_paths: std::collections::HashSet<&str> = scan_results
            .iter()
            .map(|result| result.file_path.as_str())
            .collect();
        let skipped_file_paths = PyList::empty(py);
        for candidate in &files {
            let path = candidate.to_string_lossy();
            if !scanned_paths.contains(path.as_ref()) {
                skipped_file_paths.append(path.as_ref())?;
            }
        }

        let violations_list = PyList::empty(py);
        let mut total_violations_count = 0;


        for res in scan_results {
            for m in res.matches {
                total_violations_count += 1;
                let dict = PyDict::new(py);
                dict.set_item("file", &res.file_path)?;
                dict.set_item("line", m.line_number)?;
                dict.set_item("line_content", &m.line_content)?;

                let mut matched_rules = Vec::new();
                let mut matched_detectors = Vec::new();
                let mut matched_canonical = Vec::new();
                let mut matched_statutes = Vec::new();

                for idx in m.matched_rule_indices {
                    if let Some(rule) = CODE_RULES.get(idx) {
                        // `id` historically carried the rule name; keep that field
                        // for report consumers while exposing detector identity.
                        dict.set_item("name", rule.name)?;
                        if !matched_rules.contains(&rule.legacy_rule_id) {
                            matched_rules.push(rule.legacy_rule_id);
                        }
                        if !matched_detectors.contains(&rule.detector_id) {
                            matched_detectors.push(rule.detector_id);
                        }
                        if let Some(rule_id) = rule.rule_id {
                            if !matched_canonical.contains(&rule_id) {
                                matched_canonical.push(rule_id);
                            }
                        }
                        if !matched_statutes.contains(&rule.statute) {
                            matched_statutes.push(rule.statute);
                        }
                    }
                }

                // Legacy fields: unchanged meaning and format. `aggregated_rule_ids`
                // stays the identifier ignore pragmas and older dashboards match.
                dict.set_item("aggregated_rule_ids", matched_rules.join(", "))?;
                dict.set_item("detector_ids", matched_detectors.join(", "))?;
                dict.set_item("canonical_rule_ids", matched_canonical.join(", "))?;
                dict.set_item("statutory_references", matched_statutes.join(", "))?;
                dict.set_item("severity", "error")?;

                violations_list.append(dict)?;
            }
        }

        let latency_us = start.elapsed().as_micros();
        let response_dict = PyDict::new(py);
        response_dict.set_item("total_files_discovered", inventory.discovered_files)?;
        response_dict.set_item("total_files_scanned", total_files)?;
        response_dict.set_item("total_files_skipped", skipped_file_count)?;
        response_dict.set_item("total_files_unsupported", unsupported_file_count)?;
        response_dict.set_item("unsupported_files_by_extension", unsupported_files)?;
        response_dict.set_item("native_supported_extensions", supported_extensions)?;
        response_dict.set_item("scanned_file_paths", scanned_file_paths)?;
        response_dict.set_item("skipped_file_paths", skipped_file_paths)?;
        response_dict.set_item("filesystem_walk_errors", inventory.walk_errors)?;
        response_dict.set_item("total_lines_scanned", total_lines)?;
        response_dict.set_item("scan_latency_microsec", latency_us)?;
        response_dict.set_item("total_violations", total_violations_count)?;
        response_dict.set_item("violations", violations_list)?;

        Ok(response_dict)
    }

    /// Generate fresh Ed25519 keypair for local identity
    pub fn generate_keypair<'py>(&self, py: Python<'py>) -> PyResult<&'py PyDict> {
        let pair = generate_ed25519_keypair();
        let dict = PyDict::new(py);
        dict.set_item("private_key_pem", pair.private_key_pem)?;
        dict.set_item("public_key_pem", pair.public_key_pem)?;
        dict.set_item("fingerprint", pair.fingerprint)?;
        Ok(dict)
    }

    /// Asymmetrically sign DAC block hash with local Ed25519 private key
    pub fn sign_ed25519(&self, chain_hash: &str, private_key_hex: &str) -> Option<String> {
        sign_dac_block_ed25519(chain_hash, private_key_hex)
    }

    /// Verify Ed25519 signature in constant time with public key
    pub fn verify_ed25519(&self, chain_hash: &str, signature_hex: &str, public_key_hex: &str) -> bool {
        verify_dac_block_ed25519(chain_hash, signature_hex, public_key_hex)
    }

    /// Generate dynamic domain-agnostic self-healing payload for a rule violation
    pub fn generate_healing_payload<'py>(
        &self,
        py: Python<'py>,
        rule_id: &str,
        default_name: &str,
        severity: &str,
        statute_ref: &str,
    ) -> PyResult<&'py PyDict> {
        let payload = self.remediation_graph.generate_healing_directive(rule_id, default_name, severity, statute_ref);
        let dict = PyDict::new(py);
        dict.set_item("status", payload.status)?;
        dict.set_item("violation_id", payload.violation_id)?;
        dict.set_item("rule_name", payload.rule_name)?;
        dict.set_item("severity", payload.severity)?;
        dict.set_item("reroute_directive", payload.reroute_directive)?;
        dict.set_item("statutory_reference", payload.statutory_reference)?;
        Ok(dict)
    }

    /// Dynamically load and parse all .anchor rules from governance directory
    pub fn load_rules_from_dir<'py>(
        &self,
        py: Python<'py>,
        gov_dir: &str,
    ) -> PyResult<&'py PyDict> {
        let rules = RuleLoader::load_governance_rules(Path::new(gov_dir));
        let dict = PyDict::new(py);
        dict.set_item("total_rules_loaded", rules.len())?;
        
        let rule_ids = PyList::empty(py);
        for id in rules.keys() {
            rule_ids.append(id)?;
        }
        dict.set_item("rule_ids", rule_ids)?;
        Ok(dict)
    }

    /// Synchronous zero-copy payload audit gate
    pub fn audit_payload<'py>(
        &self,
        py: Python<'py>,
        payload_bytes: &'py PyBytes,
    ) -> PyResult<&'py PyDict> {
        let raw_buffer: &[u8] = payload_bytes.as_bytes();
        let payload_str: &str = std::str::from_utf8(raw_buffer)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("Invalid UTF-8 payload: {}", e)))?;

        let audit_results = self.execute_internal_analysis(payload_str);

        let blocker_count = if !audit_results.is_compliant { audit_results.violations.len() } else { 0 };
        let risk_score = RiskScorer::calculate(blocker_count, 0, 0, 0);

        let response_dict = PyDict::new(py);
        response_dict.set_item("is_compliant", audit_results.is_compliant)?;
        response_dict.set_item("rule_version", &self.rule_set_version)?;
        response_dict.set_item("violations", audit_results.violations)?;
        // Legacy field: the identifiers the pre-detector split emitted.
        response_dict.set_item("matched_rule_ids", audit_results.matched_rule_ids)?;
        response_dict.set_item("matched_detector_ids", audit_results.matched_detector_ids)?;
        response_dict.set_item("matched_canonical_rule_ids", audit_results.matched_canonical_rule_ids)?;
        response_dict.set_item("risk_score", risk_score.total_score)?;
        response_dict.set_item("risk_level", risk_score.risk_level)?;
        response_dict.set_item("execution_microsec", audit_results.latency_us)?;

        Ok(response_dict)
    }

    /// Asynchronous non-blocking payload audit gate for FastAPI & Tokio workers
    pub fn audit_payload_async<'py>(
        &self,
        py: Python<'py>,
        payload_bytes: &'py PyBytes,
    ) -> PyResult<&'py PyAny> {
        let raw_buffer: &[u8] = payload_bytes.as_bytes();
        let payload_str = std::str::from_utf8(raw_buffer)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("Invalid UTF-8 payload: {}", e)))?
            .to_string();

        let async_core = Arc::clone(&self.async_core);
        let version = self.rule_set_version.clone();

        pyo3_asyncio::tokio::future_into_py::<_, PyObject>(py, async move {
            let task = AsyncAuditTask { payload: payload_str };
            let result = async_core.process_audit_async(task).await;

            let blocker_count = if !result.is_compliant { result.violations.len() } else { 0 };
            let risk_score = RiskScorer::calculate(blocker_count, 0, 0, 0);

            Python::with_gil(|py| {
                let dict = PyDict::new(py);
                dict.set_item("is_compliant", result.is_compliant)?;
                dict.set_item("rule_version", version)?;
                dict.set_item("violations", result.violations)?;
                dict.set_item("matched_rule_ids", result.matched_legacy_rule_ids)?;
                dict.set_item("matched_detector_ids", result.matched_detector_ids)?;
                dict.set_item("matched_canonical_rule_ids", result.matched_canonical_rule_ids)?;
                dict.set_item("risk_score", risk_score.total_score)?;
                dict.set_item("risk_level", risk_score.risk_level)?;
                dict.set_item("execution_microsec", result.latency_us)?;
                Ok(dict.into_py(py))
            })
        })
    }

    /// Enqueue signed DAC block into persistent offline journal
    pub fn queue_dac_block(&self, entry_id: &str, timestamp: &str, chain_hash: &str, signature: &str) -> PyResult<bool> {
        let entry = DacJournalEntry {
            entry_id: entry_id.to_string(),
            timestamp_utc: timestamp.to_string(),
            chain_hash: chain_hash.to_string(),
            signature: signature.to_string(),
            is_synced: false,
        };

        match self.ledger_queue.enqueue_block(&entry) {
            Ok(_) => Ok(true),
            Err(e) => Err(pyo3::exceptions::PyIOError::new_err(format!("Failed to write ledger journal: {}", e))),
        }
    }

    /// Return total pending unsynced DAC blocks queued on local disk
    pub fn get_pending_ledger_count(&self) -> usize {
        self.ledger_queue.get_pending_entries().len()
    }

    /// Mark all queued local journal blocks as synced after hub connection recovers
    pub fn flush_offline_queue(&self) -> PyResult<usize> {
        match self.ledger_queue.mark_all_synced() {
            Ok(count) => Ok(count),
            Err(e) => Err(pyo3::exceptions::PyIOError::new_err(format!("Failed to flush ledger queue: {}", e))),
        }
    }

    /// Parallel multi-threaded zero-copy directory scanner
    pub fn scan_directory<'py>(
        &self,
        py: Python<'py>,
        dir_path: &str,
    ) -> PyResult<&'py PyDict> {
        let start = Instant::now();
        let path = Path::new(dir_path);
        
        let files = DirectoryScanner::collect_files(path);
        let scan_results = DirectoryScanner::scan_parallel(&files);

        let total_files = scan_results.len();
        let total_lines: usize = scan_results.iter().map(|r| r.line_count).sum();
        let latency_us = start.elapsed().as_micros();

        let response_dict = PyDict::new(py);
        response_dict.set_item("total_files_scanned", total_files)?;
        response_dict.set_item("total_lines_scanned", total_lines)?;
        response_dict.set_item("scan_latency_microsec", latency_us)?;

        Ok(response_dict)
    }

    /// Sign DAC block hash with HMAC-SHA256 (Enterprise Hub mode)
    pub fn sign_chain_hash(&self, chain_hash: &str, secret_key: &str) -> Option<String> {
        sign_dac_chain_hash(chain_hash, secret_key)
    }

    /// Verify HMAC-SHA256 DAC block hash signature
    pub fn verify_chain_hash(&self, chain_hash: &str, signature: &str, secret_key: &str) -> bool {
        verify_dac_chain_hash(chain_hash, signature, secret_key)
    }

    /// Look up statutory legal mappings for a given rule ID
    pub fn get_statutory_mappings<'py>(
        &self,
        py: Python<'py>,
        rule_id: &str,
    ) -> PyResult<PyObject> {
        let list = PyList::empty(py);
        if let Some(mappings) = self.legal_mapper.get_mappings(rule_id) {
            for m in mappings {
                let dict = PyDict::new(py);
                dict.set_item("rule_id", m.rule_id)?;
                dict.set_item("framework_id", m.framework_id)?;
                dict.set_item("statute_title", m.statute_title)?;
                dict.set_item("primary_article", m.primary_article)?;
                dict.set_item("jurisdiction", m.jurisdiction)?;
                dict.set_item("penalty_level", m.penalty_level)?;
                list.append(dict)?;
            }
        }
        Ok(list.into())
    }

    pub fn version(&self) -> String {
        self.rule_set_version.clone()
    }

    /// The code-scanning detector table. `id` is the legacy identifier kept for
    /// compatibility; `detector_id` is unique and stable; `rule_id` is the
    /// canonical governance mapping (`null` when none is verified).
    pub fn code_rules<'py>(&self, py: Python<'py>) -> PyResult<&'py PyList> {
        let out = PyList::empty(py);
        for rule in CODE_RULES {
            let d = PyDict::new(py);
            d.set_item("id", rule.legacy_rule_id)?;
            d.set_item("detector_id", rule.detector_id)?;
            d.set_item("rule_id", rule.rule_id)?;
            d.set_item("legacy_rule_id", rule.legacy_rule_id)?;
            d.set_item("statute", rule.statute)?;
            d.set_item("name", rule.name)?;
            d.set_item("pattern", rule.pattern)?;
            d.set_item("runtime", rule.runtime_message.is_some())?;
            // A legacy identifier shared by several detectors no longer identifies
            // one check; it stays valid for migration but is deprecated.
            let shared = CODE_RULES
                .iter()
                .filter(|other| other.legacy_rule_id == rule.legacy_rule_id)
                .count()
                > 1;
            d.set_item("legacy_id_deprecated", shared)?;
            out.append(d)?;
        }
        Ok(out)
    }
}

impl AnchorEngine {
    fn execute_internal_analysis<'a>(&self, source: &'a str) -> InternalAuditResult<'a> {
        let start = Instant::now();
        let mut violations = Vec::new();
        let mut matched_rule_ids = Vec::new();
        let mut matched_detector_ids = Vec::new();
        let mut matched_canonical_rule_ids = Vec::new();

        let matches = self.runtime_regex_set.matches(source);
        for (runtime_index, &rule_index) in self.runtime_rule_indices.iter().enumerate() {
            if matches.matched(runtime_index) {
                let rule = &CODE_RULES[rule_index];
                if let Some(message) = rule.runtime_message {
                    violations.push(message);
                    matched_rule_ids.push(rule.legacy_rule_id);
                    matched_detector_ids.push(rule.detector_id);
                    if let Some(rule_id) = rule.rule_id {
                        matched_canonical_rule_ids.push(rule_id);
                    }
                }
            }
        }

        let is_compliant = violations.is_empty();
        let latency_us = start.elapsed().as_micros();

        InternalAuditResult {
            is_compliant,
            violations,
            matched_rule_ids,
            matched_detector_ids,
            matched_canonical_rule_ids,
            latency_us,
        }
    }
}

/// PyO3 Module entry point
#[pymodule]
fn anchor_core_rs(_py: Python, m: &PyModule) -> PyResult<()> {
    m.add_class::<AnchorEngine>()?;
    Ok(())
}


#[cfg(test)]
mod runtime_rule_tests {
    use super::{validate_code_rules, CodeRule, CODE_RULES};
    use regex::Regex;
    use std::collections::HashSet;

    // Fixtures for validate_code_rules(). They intentionally duplicate identities
    // that the real table no longer contains.
    fn rule(
        detector_id: &'static str,
        rule_id: Option<&'static str>,
        legacy: &'static str,
    ) -> CodeRule {
        CodeRule {
            detector_id,
            rule_id,
            legacy_rule_id: legacy,
            statute: "TEST",
            name: "test detector",
            runtime_message: None,
            pattern: "x",
            runtime_pattern: None,
        }
    }

    #[test]
    fn shipped_table_passes_validation() {
        assert_eq!(validate_code_rules(CODE_RULES), Ok(()));
    }

    #[test]
    fn detector_ids_are_unique() {
        let mut seen = HashSet::new();
        for rule in CODE_RULES {
            assert!(
                seen.insert(rule.detector_id),
                "duplicate detector_id {}",
                rule.detector_id
            );
        }
    }

    #[test]
    fn duplicate_detector_ids_are_rejected() {
        let rules = [
            rule("CODE-A", None, "AGT-001"),
            rule("CODE-A", None, "SEC-002"),
        ];
        let err = validate_code_rules(&rules).expect_err("duplicate detector_id must be rejected");
        assert!(err.contains("duplicate detector_id: CODE-A"), "{err}");
    }

    #[test]
    fn duplicate_canonical_mapping_is_rejected_unless_allowed() {
        let rules = [
            rule("CODE-A", Some("SEC-002"), "AGT-001"),
            rule("CODE-B", Some("SEC-002"), "SEC-002"),
        ];
        let err =
            validate_code_rules(&rules).expect_err("duplicate canonical mapping must be rejected");
        assert!(err.contains("canonical rule_id SEC-002"), "{err}");
    }

    #[test]
    fn repeated_legacy_ids_are_allowed() {
        // Legacy IDs are shared on purpose: AGT-001 historically covered two
        // different checks, and both must keep emitting it during migration.
        let rules = [
            rule("CODE-AGT-001-TRANSPARENCY", None, "AGT-001"),
            rule("CODE-AGT-001-OVERSIGHT", Some("ETH-003"), "AGT-001"),
        ];
        assert_eq!(validate_code_rules(&rules), Ok(()));
    }

    #[test]
    fn sec007_static_and_runtime_patterns_have_distinct_scopes() {
        let rule: &CodeRule = CODE_RULES
            .iter()
            .find(|rule| rule.legacy_rule_id == "SEC-007")
            .expect("SEC-007 must exist");
        let static_pattern = Regex::new(rule.pattern).expect("static SEC-007 regex must compile");
        let runtime_pattern = Regex::new(
            rule.runtime_pattern.unwrap_or(rule.pattern),
        )
        .expect("runtime SEC-007 regex must compile");

        assert!(static_pattern.is_match("os.system(cmd)")); // anchor: ignore SEC-007 -- regression fixture string, not execution
        assert!(!runtime_pattern.is_match("os.system(cmd)")); // anchor: ignore SEC-007 -- regression fixture string, not execution
        assert!(runtime_pattern.is_match("rm -rf /")); // anchor: ignore SEC-007 -- regression fixture string, not execution
        assert!(runtime_pattern.is_match("subprocess.run(cmd, shell=True)")); // anchor: ignore SEC-007 -- regression fixture string, not execution
    }
}
