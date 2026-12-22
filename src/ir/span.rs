#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FileId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Span {
    pub file_id: u16,
    pub line: u32,
}

impl Span {
    pub fn new(file_id: FileId, line: usize) -> Self {
        Self {
            file_id: file_id.0,
            line: line as u32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileTable {
    files: Vec<String>,
}

impl FileTable {
    pub fn new() -> Self {
        Self { files: Vec::new() }
    }

    pub fn add(&mut self, display_path: impl Into<String>) -> FileId {
        let id = self.files.len() as u16;
        self.files.push(display_path.into());
        FileId(id)
    }

    pub fn get(&self, file_id: u16) -> Option<&str> {
        self.files.get(file_id as usize).map(|s| s.as_str())
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: String,
    pub file: Option<String>,
    pub line: usize,
    pub message: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub fix_hint: String,
    pub counterexample: Option<String>,
}

impl Diagnostic {
    pub fn new(
        code: impl Into<String>,
        line: usize,
        message: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            file: None,
            line,
            message: message.into(),
            expected: None,
            actual: None,
            fix_hint: fix_hint.into(),
            counterexample: None,
        }
    }

    pub fn with_file(mut self, file: impl Into<String>) -> Self {
        self.file = Some(file.into());
        self
    }

    pub fn with_opt_file(mut self, file: Option<&str>) -> Self {
        self.file = file.map(|s| s.to_string());
        self
    }

    pub fn with_span(mut self, file_table: &FileTable, span: Span) -> Self {
        self.line = span.line as usize;
        self.file = file_table.get(span.file_id).map(|s| s.to_string());
        self
    }

    pub fn with_expected_actual(
        mut self,
        expected: impl Into<String>,
        actual: impl Into<String>,
    ) -> Self {
        self.expected = Some(expected.into());
        self.actual = Some(actual.into());
        self
    }

    pub fn with_counterexample(mut self, ce: impl Into<String>) -> Self {
        self.counterexample = Some(ce.into());
        self
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push('{');
        out.push_str(&format!("\"code\":{},", json_str(&self.code)));
        if let Some(ref f) = self.file {
            out.push_str(&format!("\"file\":{},", json_str(f)));
        }
        out.push_str(&format!("\"line\":{},", self.line));
        out.push_str(&format!("\"message\":{},", json_str(&self.message)));
        if let Some(ref e) = self.expected {
            out.push_str(&format!("\"expected\":{},", json_str(e)));
        }
        if let Some(ref a) = self.actual {
            out.push_str(&format!("\"actual\":{},", json_str(a)));
        }
        if let Some(ref c) = self.counterexample {
            out.push_str(&format!("\"counterexample\":{},", json_str(c)));
        }
        out.push_str(&format!("\"fix_hint\":{}", json_str(&self.fix_hint)));
        out.push('}');
        out
    }
}

pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn diagnostics_to_json(
    ok: bool,
    diags: &[Diagnostic],
    tests_passed: usize,
    fuzz_checked: usize,
) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"ok\": {},\n", ok));
    out.push_str(&format!("  \"tests_passed\": {},\n", tests_passed));
    out.push_str(&format!(
        "  \"contract_samples_checked\": {},\n",
        fuzz_checked
    ));
    out.push_str("  \"diagnostics\": [");
    if !diags.is_empty() {
        out.push('\n');
        for (i, d) in diags.iter().enumerate() {
            out.push_str("    ");
            out.push_str(&d.to_json());
            if i + 1 < diags.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}");
    out
}
