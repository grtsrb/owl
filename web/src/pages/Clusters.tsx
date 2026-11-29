import type { ReactElement } from "react";
import { DocHelp } from "./Docs";
import { DOC_HELP } from "../dochelp";
import { Link } from "react-router-dom";
import { api, type Cluster } from "../api";
import { useAppData } from "../App";
import { unrecognizedIn, workloadCount, workloadsFor } from "../clusterview";
import { ago, CountBadges, Empty, ErrorBox, LevelBar, Loading, useApi } from "../ui";
import { clusterCounts, hostOSStatus, k8sStatus } from "./Overview";
import { SourceIcon } from "../icons";

export default function Clusters() {
  const { clusters, error } = useAppData();
  const report = useApi(api.report);
  const inv = useApi(api.inventory);

  if (error || report.error || inv.error) return <ErrorBox error={error ?? report.error ?? inv.error} retry={() => { report.reload(); inv.reload(); }} />;
  if (!clusters || !report.data || !inv.data) return <Loading />;

  const card = (cl: Cluster) => {
    const counts = clusterCounts(report.data!.components, cl.name);
    const k8s = k8sStatus(report.data!.components, cl.name, cl.kind);
    const os = cl.kind === "host" ? hostOSStatus(report.data!.components, cl.name) : null;
    const wl = workloadCount(workloadsFor(cl.name, report.data!, inv.data!));
    const unrec = unrecognizedIn(cl.name, inv.data!).length;
    return (
      <Link key={cl.name} to={`/clusters/${encodeURIComponent(cl.name)}`} className="cc2">
        <span className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
          <span className="stack" style={{ gap: 2 }}>
            <span className="cc2-name"><SourceIcon kind={cl.kind} />{cl.name}</span>
            <span className="subtle" style={{ margin: 0 }}>Tenant {cl.tenant}</span>
          </span>
          <span className="tag tone-info">{cl.stage}</span>
        </span>
        {cl.lastSeenAt ? (
          <>
            {cl.kind === "host" ? (
              <>
                <span className="cc2-k8s">
                  <span className="stack" style={{ gap: 2 }}>
                    <span className="subtle" style={{ margin: 0 }}>Docker Engine</span>
                    <span className="mono">{cl.host?.engineVersion || "—"}</span>
                  </span>
                  {k8s ? <span className={`badge lvl-${k8s.level}`}>{k8s.text}</span> : <span className="subtle" style={{ margin: 0 }} title={cl.host?.engineNote}>not scored</span>}
                </span>
                <span className="cc2-k8s">
                  <span className="stack" style={{ gap: 2 }}>
                    <span className="subtle" style={{ margin: 0 }}>OS</span>
                    <span className="mono">{cl.host?.operatingSystem || "—"}</span>
                  </span>
                  {os ? <span className={`badge lvl-${os.level}`}>{os.text}</span> : <span className="subtle" style={{ margin: 0 }} title={cl.host?.osNote}>not scored</span>}
                </span>
              </>
            ) : (
              <span className="cc2-k8s">
                <span className="stack" style={{ gap: 2 }}>
                  <span className="subtle" style={{ margin: 0 }}>Kubernetes</span>
                  <span className="mono">{cl.kubernetesVersion || "—"}</span>
                </span>
                {k8s && <span className={`badge lvl-${k8s.level}`}>{k8s.text}</span>}
              </span>
            )}
            <span className="stack">
              <LevelBar counts={counts} thin />
              <CountBadges counts={counts} />
            </span>
          </>
        ) : (
          <span className="callout info">Waiting for the first report from its agent.</span>
        )}
        <span className="cc2-foot">
          <span className="subtle" style={{ margin: 0 }}>{wl} {wl === 1 ? "workload" : "workloads"} · reported {ago(cl.lastSeenAt)}</span>
          {unrec > 0 && <span className="tag tone-warn">{unrec} unrecognized {unrec === 1 ? "image" : "images"}</span>}
        </span>
      </Link>
    );
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Clusters &amp; hosts<DocHelp to={DOC_HELP.clusters} label="clusters, stages and tenants" /></h1>
          <p className="muted">Everything running in each Kubernetes cluster and Docker host: every workload, its image and what we know about it.</p>
        </div>
        <Link to="/settings/clusters" className="btn primary">+ Add cluster or host</Link>
      </div>
      {clusters.length === 0 ? <Empty>No clusters or hosts yet. <Link to="/settings/clusters">Add one</Link>.</Empty> : (
        <>
          <Section title="Kubernetes clusters" sources={clusters.filter((c) => c.kind !== "host")}
            empty="No Kubernetes clusters yet." card={card} />
          <Section title="Docker hosts" sources={clusters.filter((c) => c.kind === "host")}
            empty="No Docker hosts yet." card={card} />
        </>
      )}
    </>
  );
}

/** One group on the page (clusters or hosts): a heading with its count, then the cards. */
function Section({ title, sources, empty, card }: { title: string; sources: Cluster[]; empty: string; card: (c: Cluster) => ReactElement }) {
  return (
    <section className="src-section">
      <h2>{title} <span className="subtle">{sources.length}</span></h2>
      {sources.length === 0
        ? <p className="muted">{empty} <Link to="/settings/clusters">Add one</Link>.</p>
        : <div className="ccards big">{sources.map(card)}</div>}
    </section>
  );
}
