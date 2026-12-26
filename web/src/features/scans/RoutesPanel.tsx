import { useState } from "react";

import { Icon } from "../../components/icons.tsx";
import { SidePanel } from "../../components/SidePanel.tsx";
import { Button, Chip, Notice } from "../../components/ui.tsx";
import { Select } from "../projects/parts.tsx";
import p from "../projects/projects.module.css";
import a from "../users/admin.module.css";
import { ROUTES_PAGE, useScanRoutes } from "./api.ts";
import {
  formatCount,
  UNRESOLVED_ROUTES,
  type CodeRoutes,
  type Scan,
  type ScanRoute,
} from "./format.ts";
import s from "./scans.module.css";

/** How many routes the code declares, in Opengrep's card (design: ScanDetail05). */
export function RoutesBox({ routes, onOpen }: { routes: CodeRoutes; onOpen: () => void }) {
  return (
    <div className={s.routes}>
      <span>
        <strong>
          {formatCount(routes.total)} {routes.total === 1 ? "route" : "routes"}
        </strong>{" "}
        in the code
        {routes.total > 0 && ` · ${formatCount(routes.resolved)} resolved`}
      </span>
      <Button variant="secondary" className={s.routesButton} onClick={onOpen}>
        View routes
      </Button>
    </div>
  );
}

type Shown = "all" | "resolved" | "unresolved";

/**
 * The routes that the code of a scan declares (design: ScanDetail05, g). They
 * come from the scanned code: plain text, never links (SEC-16).
 */
export function RoutesPanel({
  scan,
  routes,
  onClose,
}: {
  scan: Scan;
  routes: CodeRoutes;
  onClose: () => void;
}) {
  return (
    <SidePanel
      title="Routes in the code"
      subtitle={`Scan #${scan.number} · Opengrep · Express`}
      footer={null}
      wide
      onClose={onClose}
    >
      {routes.total === 0 ? (
        <div className={p.empty}>
          <span className={p.emptyIcon}>
            <Icon name="code" size={20} />
          </span>
          <span className={p.emptyTitle}>No Express routes found in the code.</span>
          <span className={p.emptyText}>
            whisker looks for Express routes only. The code findings are kept.
          </span>
        </div>
      ) : (
        <RouteList scan={scan} routes={routes} />
      )}
    </SidePanel>
  );
}

function RouteList({ scan, routes }: { scan: Scan; routes: CodeRoutes }) {
  const [shown, setShown] = useState<Shown>("all");
  const [page, setPage] = useState(0);
  const query = useScanRoutes(scan, shown === "all" ? null : shown === "resolved", page);
  const list = query.data;
  const first = page * ROUTES_PAGE;

  if (query.isError && !list) {
    return (
      <Notice tone="error" icon="alert">
        The routes could not be loaded. Reload the page to try again.
      </Notice>
    );
  }
  if (!list) return null;
  if (list.state === "deleted") {
    return (
      <Notice tone="info" icon="archive">
        The routes were deleted with the code of this scan.
      </Notice>
    );
  }
  if (list.state === "pending") {
    return (
      <Notice tone="info" icon="clock">
        The routes appear when this scan has looked for secrets, because one of them could be in a
        path.
      </Notice>
    );
  }
  const missing = shown === "all" ? routes.total - list.total : 0;
  return (
    <>
      <div className={a.filters}>
        <Select
          label="Show"
          fieldClassName={a.filterField}
          small
          width={140}
          value={shown}
          onChange={(e) => {
            const v = e.target.value;
            setShown(v === "resolved" || v === "unresolved" ? v : "all");
            setPage(0);
          }}
        >
          <option value="all">All</option>
          <option value="resolved">Resolved</option>
          <option value="unresolved">Not resolved</option>
        </Select>
        <span className={a.footer}>
          {formatCount(routes.resolved)} resolved · {formatCount(routes.total - routes.resolved)}{" "}
          not resolved
        </span>
      </div>
      {list.routes.length === 0 ? (
        <span className={s.footnote}>No route is like that.</span>
      ) : (
        <>
          <div className={a.tableWrap}>
            <table className={a.table}>
              <thead>
                <tr>
                  <th scope="col">Method</th>
                  <th scope="col">Path</th>
                  <th scope="col">File and line</th>
                  <th scope="col">Resolved</th>
                </tr>
              </thead>
              <tbody>
                {list.routes.map((r, i) => (
                  <RouteRow key={first + i} route={r} />
                ))}
              </tbody>
            </table>
          </div>
          <div className={a.pager}>
            <p className={a.footer} aria-live="polite">
              {`Showing ${formatCount(first + 1)}–${formatCount(first + list.routes.length)} of ${formatCount(list.total)} ${list.total === 1 ? "route" : "routes"}`}
              {missing > 0 &&
                ` · ${formatCount(missing)} more ${missing === 1 ? "is" : "are"} not kept`}
            </p>
            <div className={a.pagerButtons}>
              <Button
                variant="secondary"
                className={a.pagerButton}
                disabled={page === 0}
                onClick={() => setPage(page - 1)}
              >
                Previous
              </Button>
              <Button
                variant="secondary"
                className={a.pagerButton}
                disabled={first + ROUTES_PAGE >= list.total}
                onClick={() => setPage(page + 1)}
              >
                Next
              </Button>
            </div>
          </div>
        </>
      )}
    </>
  );
}

function RouteRow({ route }: { route: ScanRoute }) {
  const place = `${route.file}:${route.line}`;
  return (
    <tr>
      <td className={s.routeMethod}>{route.method}</td>
      <td className={s.routePath}>
        {route.path_hidden ? (
          <span className={s.footnote}>Hidden: this path has a secret</span>
        ) : (
          <span className={s.routeText}>{route.path}</span>
        )}
      </td>
      <td>
        <span className={s.routePlace} title={place}>
          <bdi>{place}</bdi>
        </span>
      </td>
      <td className={s.routeState}>
        {route.unresolved_reason ? (
          <>
            <Chip tone="warning" icon="alert">
              Not resolved
            </Chip>
            <span className={s.routeReason}>{UNRESOLVED_ROUTES[route.unresolved_reason]}</span>
          </>
        ) : (
          <Chip tone="success" icon="check">
            Resolved
          </Chip>
        )}
      </td>
    </tr>
  );
}
