use clap::ValueEnum;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, ValueEnum, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    En,
    Ar,
}

impl Language {
    pub fn pick<'a>(self, english: &'a str, arabic: &'a str) -> &'a str {
        match self {
            Self::En => english,
            Self::Ar => arabic,
        }
    }

    pub fn text(self, pair: &[String; 2]) -> &str {
        self.pick(&pair[0], &pair[1])
    }
}
