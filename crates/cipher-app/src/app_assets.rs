use std::borrow::Cow;

use gpui_kit::{AssetSource, Result, SharedString, assets::AllAssets};

pub const LOGO_ASSET_PATH: &str = "brand/logo.png";
const LOGO_PNG: &[u8] = include_bytes!("../assets/logo.png");

pub struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path == LOGO_ASSET_PATH {
            return Ok(Some(Cow::Borrowed(LOGO_PNG)));
        }
        AllAssets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut items = AllAssets.list(path)?;
        if LOGO_ASSET_PATH.starts_with(path) {
            items.push(SharedString::from(LOGO_ASSET_PATH));
        }
        Ok(items)
    }
}
