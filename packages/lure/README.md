# @agent-trap/lure

Part of [agent-trap](https://github.com/iam1980/agent-trap), the honeypot for AI agents (ARTEX, AntiFox, PentAGI…). It adds hidden links that lead agents from a static site to your trap.

Hidden lure links for sites that cannot run the trap themselves (static sites, CMS pages). They
point automated agents at your agent-trap deployment, usually a [decoy host](../../deploy/README.md#1-decoy-host).
People never see them: the links are off-screen, `aria-hidden`, not focusable and `rel="nofollow"`.
The script does not track visitors.

**Script tag** (for agents that run JavaScript):

```html
<script
  src="https://cdn.jsdelivr.net/npm/@agent-trap/lure/dist/lure.min.js"
  data-base="https://admin-old.example.com"
  defer
></script>
```

Optional attributes: `data-paths="/internal/staff-portal,/legacy/admin-console"` (must match the
trap's `lure.paths`), `data-label`, and `data-comment="false"`.

**Static HTML at build time** (also reaches agents that only fetch HTML, which is most of them):

```ts
import { lureHtml } from '@agent-trap/lure';
const snippet = lureHtml({ base: 'https://admin-old.example.com' }); // insert before </body>
```

Sites that already run agent-trap (Express, Next, Worker, container) do not need this package.
Use `trap.lureHtml()` instead.
