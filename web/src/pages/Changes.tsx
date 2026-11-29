import { api, type Change } from "../api";
import { useReporting } from "../App";
import { SourceIcon } from "../icons";
import { useClusterSelection } from "../model";
import { ago, Card, Empty, ErrorBox, Loading, Tag, useApi } from "../ui";
import { DocHelp } from "./Docs";
import { DOC_HELP } from "../dochelp";

const typeLabel: Record<string, [string, string]> = {
  image_changed: ["changed", "info"],
  added: ["added", "ok"],
  removed: ["removed", "warn"],
  kubernetes_version_changed: ["kubernetes", "info"],
  engine_version_changed: ["docker engine", "info"],
  os_changed: ["os", "info"],
  package_changed: ["apt package", "info"],
  engine_replaced: ["new docker engine", "warn"],
  cluster_replaced: ["new cluster", "warn"],
  first_snapshot: ["first report", "neutral"],
};

export default function Changes() {
  const reporting = useReporting();
  const sel = useClusterSelection(reporting);
  // One cluster: ask the server for just that one; several: fetch recent history and filter here.
  const one = sel.selected.length === 1 ? sel.selected[0] : "";
  const changes = useApi(() => api.changes(one, one ? 300 : 1000), [one]);
  const shown = changes.data?.filter((c) => sel.selected.includes(c.cluster));

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Changes<DocHelp to={DOC_HELP.changes} label="change history" /></h1>
          <p className="muted">Image, Kubernetes, Docker Engine, OS and apt package version changes reported by the agents (template changes only), for the clusters and hosts selected above.</p>
        </div>
      </div>
      <Card>
        {changes.error ? <ErrorBox error={changes.error} retry={changes.reload} /> : !shown ? <Loading /> :
          shown.length === 0 ? <Empty>No changes recorded yet.</Empty> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>When</th><th>Where</th><th>Type</th><th>Workload</th><th>Change</th></tr></thead>
                <tbody>{shown.map((c) => <Row key={c.id} c={c} kind={reporting?.find((r) => r.name === c.cluster)?.kind} />)}</tbody>
              </table>
            </div>
          )}
      </Card>
    </>
  );
}

function Row({ c, kind }: { c: Change; kind?: "cluster" | "host" }) {
  const [label, tone] = typeLabel[c.type] ?? [c.type, "neutral"];
  return (
    <tr>
      <td title={c.at} style={{ whiteSpace: "nowrap" }}>{ago(c.at)}</td>
      <td style={{ whiteSpace: "nowrap" }}><SourceIcon kind={kind} />{c.cluster}</td>
      <td><Tag tone={tone}>{label}</Tag></td>
      <td>{c.workload ? <>{c.namespace ? c.namespace + "/" : ""}{c.workload}<div className="subtle">{c.kind}{c.container ? " · " + c.container : ""}</div></> : "—"}</td>
      <td className="mono">
        {c.oldValue && <span className="old" title={c.oldValue}>{shortDigests(c.oldValue)}</span>}
        {c.oldValue && c.newValue && " → "}
        {c.newValue && <span title={c.newValue}>{shortDigests(c.newValue)}</span>}
      </td>
    </tr>
  );
}

/** Image digests cut to 12 hex characters (the full value is in the tooltip): 64 characters overflow the column. */
function shortDigests(v: string): string {
  return v.replace(/sha256:([0-9a-f]{12})[0-9a-f]{52}/g, "sha256:$1…");
}
