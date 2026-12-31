---
section: Changed
---
The admin status strip and urgent banner now have their own asset libraries
(`mcp_sentinel/status_strip`, `mcp_sentinel/banner`). Strip rules live in
`css/status-strip.css` and banner rules in `css/banner.css`; they were
removed from `admin.css` and `dashboard.css`. Settings and sealed tokens
use the same two-column readiness cell and next-step spacing as the
dashboard. A site-wide critical banner no longer loads dashboard layout
CSS or the charts stylesheet. Rebuild caches (`drush cr`); no `updatedb`.
