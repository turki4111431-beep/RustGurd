//! Error messages are fixed strings. Parser and subprocess diagnostics can
//! contain whole input lines, so never forward them to the terminal.
use crate::language::Language;

#[derive(Clone, Copy, Debug)]
pub struct Error(&'static str, &'static str);

impl Error {
    pub const fn new(en: &'static str, ar: &'static str) -> Self {
        Self(en, ar)
    }

    pub fn message(self, language: Language) -> &'static str {
        language.pick(self.0, self.1)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub const READ: Error = Error::new(
    "Cannot safely read repository data. Check permissions, regular files and links.",
    "تعذّرت قراءة بيانات المستودع بأمان. تحقّق من الأذونات والملفات والروابط.",
);

pub const WRITE: Error = Error::new(
    "Cannot write the file. Check the destination, permissions and existing files.",
    "تعذّرت كتابة الملف. تحقّق من الوجهة والأذونات والملفات الموجودة.",
);

pub const LIMIT: Error = Error::new(
    "Scan limit reached. Narrow the scope or review the file, byte and finding limits.",
    "تم بلوغ حد الفحص. قلّل نطاق الفحص أو راجع حدود الملفات والحجم والنتائج.",
);
