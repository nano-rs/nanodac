# nano/spool API and OCSF 1.10.0 audit (`v2.5.0-rc.1`)

Updated for **nano/spool** + **nano/etch** + **OCSF 1.10.0** (`v2.5.0-rc.1`) against
`spike/nano-ocsf-poc` on 2026-12-03 (superseding the earlier 2026-11-08 ClickHouse OCSF 1.9.0 audit).

## Contract decisions

- **nano/spool** stores native OCSF `1.10.0` events (normalized by **nano/etch**) and
  queries them through nPL (`logs` default, plus `spans`, `metrics`, and `risk` datasets)
  with zero ClickHouse materialized views.
- `GET /api/schema/fields` returns `schema: "ocsf"` and `fields` (merging canonical OCSF
  promoted fields with live discovered segment fields for callers with `search:execute`).
- The OCSF registry embeds both OCSF `1.9.0` and `1.10.0` contracts (88 classes, 201 objects,
  including `4015` `dns_zone_transfer_activity`, `ai_capability`, `ai_status`, `dns_soa`,
  `firewall_rule_evaluation`, `physical_site`, `site_zone`, and `wifi`). nanodac embeds
  the canonical OCSF `1.10.0` graph for offline validation and warns on unknown or legacy
  flat UDM columns.
- **2-tier detection runtime**:
  - **Tier-0 real-time** (`detection_mode: real-time`): stateless single-event filters and
    stateless transforms (`| where`, `| eval`, `| risk`, `| rename`, `| table`, `| fields`)
    evaluate in-flight at ingest in `< 50 ms` with zero materialized views. `class_uid=2004`
    (Detection Finding) is never re-evaluated by Tier-0 rules to prevent feedback loops.
  - **Tier-1 scheduled** (`detection_mode: scheduled`): stateful / cross-event queries
    (`| stats`, `| timechart`, `| eventstats`, `| prevalence`, `| join`, `| dedup`, `| top`,
    `| rare`, `| sort`, `| head`) and non-logs datasets (`dataset: risk`, `spans`, `metrics`)
    evaluate on cron schedule with 72h late-arrival back-checks.
- SemVer prerelease versions such as `2.5.0-rc.1` (`-rc.N`) are parsed and compared per
  SemVer 2.0.0 rules.
- First-party parser and rule content follows `main`; the UDM archive remains on
  `legacy/clickhouse`.
- API keys use `X-API-Key`. `NANOSIEM_SEARCH_URL` remains optional for deployments
  that expose search separately (e.g. `:3002` beside `:3000` in local dev).
- The search response has `results`, `total_count`, `execution_time_ms`, and `fields`
  (plus optional `display_type`, `queue_wait_ms`, `server_wall_ms`).
- Circuit breaker reset is exposed at `POST /api/detections/{id}/circuit-breaker/reset`.

## Route parity

| nanodac surface | nano v2 route or local surface | Status |
| --- | --- | --- |
| Rule list/create | `GET/POST /api/rules` | Ported |
| Rule get/update/delete | `GET/PUT/DELETE /api/rules/{id}` | Ported |
| Pause/resume/promote/demote | `POST /api/rules/{id}/{action}` with `expected_mode` | Ported; #16/#17 guards retained |
| Test saved/ad-hoc rule | `POST /api/rules/{id}/test`, `POST /api/rules/test` | Ported |
| Search | `POST /api/search` on the API or configured search URL | Ported to v2 response shape |
| Field catalog | `GET /api/schema/fields` | Ported; lake-only version/strict checks removed |
| Enterprise hint job | `POST /api/melod/detection/hints`, `GET /api/melod/jobs/{job_id}` | Ported; enterprise-only |
| Health | `GET /health` | Ported |
| Manual trigger | `POST /api/rules/{id}/trigger` | Ported |
| Validate/format | `POST /api/rules/validate`, `POST /api/rules/format` | Ported |
| Matches/stats | `GET /api/rules/{id}/matches`, `GET /api/rules/stats` | Ported |
| Bulk/import/export | `POST /api/rules/bulk-update`, `POST /api/rules/import`, `GET /api/rules/export` | Ported |
| Rule repository list/create | `GET/POST /api/rule-repositories` | Ported |
| Rule repository sync/browse/preview/import/coverage | `/api/rule-repositories/...` | Ported |
| MITRE coverage | `GET /api/mitre/coverage` | Ported |
| Observability reads | `GET /api/observability/{metric-monitors,slos,synthetics}` | Ported |
| Metrics | `GET /api/search/metrics/names`, `POST /api/search/metrics/timeseries` | Ported |
| Pipeline list/create/update | `GET/POST /api/log-sources`, `PUT /api/log-sources/{id}` | Ported |
| Pipeline draft/capabilities | `GET /api/log-sources/{id}/draft-status`, `GET .../pipe-capabilities` | Ported |
| Pipeline preview/validate/publish/revert | v2 `pipe-preview`, `validate-vrl`, `publish`, and version `revert` routes | Ported |
| Pipeline versions/deployments | `GET /api/log-sources/{id}/versions`, `GET .../deployments` | Ported; lake rollout routes replaced |
| Parser repository reads/sync | `/api/parser-repositories/...` | Ported |
| Collector catalog/status | `GET /api/marketplace/catalog?category=collector`, `GET .../catalog/{slug}` | Ported; hosted-collector routes replaced |
| Source readiness | `GET /api/log-sources/connect-status`, `GET .../health-series` | Ported; lake source-onboarding route replaced |
| Add-data guidance inspection | v2 ingest endpoint plus collector catalog | Ported; lake pull-source route removed |
| Git/issue/file authoring tools | Local filesystem, git, and `gh` | Retained; independent of storage engine |
| Standalone Sigma conversion | No v2 endpoint | Intentionally dropped by #14; curated nPL import remains |

## Lake routes removed from runtime use

| Removed route | v2 replacement |
| --- | --- |
| `/api/log-sources/{id}/rollouts` and `/api/log-sources/rollouts` | Per-source `/versions` and `/deployments` |
| `/api/log-sources/{id}/pipe-inputs` | `/pipe-capabilities`; route identities remain in saved v2 steps |
| `/api/pull-sources` | Collector entries in `/api/marketplace/catalog` |
| `/api/marketplace/collectors` | `/api/marketplace/catalog?category=collector` |
| `/api/marketplace/collectors/{slug}` | `/api/marketplace/catalog/{slug}` |
| `/api/source-onboarding` | `/api/log-sources/connect-status` plus `/health-series` |

No route gaps remain in the nanodac tool surface.
