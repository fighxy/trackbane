//! Default gpui-kit icon bundle plus only the extra icons used by Trackbane.

use std::borrow::Cow;

use gpui_kit::{AssetSource, Result, SharedString};

gpui_kit::assets::icon_assets!(
    ExtraIcons,
    [
        ShieldCheck,
        AppWindow,
        Activity,
        ChartColumn,
        ListFilter,
        Network,
        Database,
    ]
);

pub struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if let Some(bytes) = ExtraIcons.load(path)? {
            return Ok(Some(bytes));
        }
        gpui_kit::assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut paths = ExtraIcons.list(path)?;
        for item in gpui_kit::assets::Assets.list(path)? {
            if !paths.contains(&item) {
                paths.push(item);
            }
        }
        Ok(paths)
    }
}
