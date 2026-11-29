// Settings → Clusters & hosts: the clusters and hosts tables, agent install settings, and the add / edit /
// delete / token dialogs (the token dialogs are also used by Backups → import).
import { useState } from "react";
import { Link } from "react-router-dom";
import { agentSecretYAML, api, ApiError, download, hostEnvFile, useIsAdmin, writeErrorText, type Cluster, type ServerSettings } from "../api";
import { Icon, SourceIcon } from "../icons";
import { useAppData } from "../App";
import { ago, Card, Empty, ErrorBox, Loading, Msg, Tag, useApi } from "../ui";
import { Dialog, useWrite } from "./Settings";

export type SourceKind = Cluster["kind"];
type DialogState =
  | { kind: "add"; source: SourceKind }
  | { kind: "edit"; c: Cluster }
  | { kind: "delete"; c: Cluster }
  | { kind: "token"; cluster: string; source: SourceKind; token: string; rotated: boolean };

export default function ClustersTab() {
  const { clusters, reload } = useAppData();
  const settings = useApi(api.settings);
  const w = useWrite();
  const [dlg, setDlg] = useState<DialogState | null>(null);
  const canWrite = useIsAdmin();

  if (!clusters) return <Loading />;
  const close = () => { setDlg(null); reload(); };

  async function rotate(c: Cluster) {
    const until = c.kind === "host" ? "its .env is updated and the agent recreated" : "its Secret is updated and the pod restarted";
    if (!confirm(`Rotate the token for ${c.name}? The current agent is rejected until ${until}.`)) return;
    const r = await w.run(() => api.rotateToken(c.name));
    if (r) setDlg({ kind: "token", cluster: c.name, source: c.kind, token: r.token, rotated: true });
  }

  // sourceTable: one table per kind (clusters, hosts); versionHead names what the Version column shows.
  const sourceTable = (list: Cluster[], versionHead: string, empty: string) => list.length === 0 ? <Empty>{empty}</Empty> : (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Name</th><th>Stage</th><th>Tenant</th><th>{versionHead}</th><th>Last report</th><th></th></tr></thead>
        <tbody>
          {list.map((c) => (
            <tr key={c.name}>
              <td style={{ whiteSpace: "nowrap" }}><Link to={`/clusters/${encodeURIComponent(c.name)}`}><b><SourceIcon kind={c.kind} />{c.name}</b></Link></td>
              <td>{c.stage}</td><td>{c.tenant}</td>
              <td className="mono" style={{ whiteSpace: "nowrap" }} title={c.agentVersion ? `agent ${c.agentVersion}` : undefined}>{(c.kind === "host" ? c.host?.engineVersion : c.kubernetesVersion) || "—"}</td>
              <td><Status c={c} /></td>
              <td>
                <div className="row" style={{ justifyContent: "flex-end", gap: 6, minWidth: 150 }}>
                  <button className="btn small" disabled={!canWrite || w.busy} onClick={() => setDlg({ kind: "edit", c })}>Edit</button>
                  <button className="btn small" disabled={!canWrite || w.busy} onClick={() => rotate(c)}>Rotate token</button>
                  <button className="btn small danger" disabled={!canWrite || w.busy} onClick={() => setDlg({ kind: "delete", c })}>Delete</button>
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );

  return (
    <>
      <Card title="Kubernetes clusters" actions={<>
        <a className="btn" href={api.agentManifestURL} download="agent.yaml">Download agent.yaml</a>
        <button className="btn primary" disabled={!canWrite} onClick={() => setDlg({ kind: "add", source: "cluster" })}>+ Add cluster</button>
      </>}>
        {sourceTable(clusters.filter((c) => c.kind !== "host"), "Kubernetes",
          "No Kubernetes clusters yet. Add one, then apply its token Secret and agent.yaml.")}
      </Card>

      <Card title="Docker hosts" actions={<>
        <a className="btn" href={api.hostComposeURL} download="compose.yaml">Download host compose.yaml</a>
        <button className="btn primary" disabled={!canWrite} onClick={() => setDlg({ kind: "add", source: "host" })}>+ Add host</button>
      </>}>
        {sourceTable(clusters.filter((c) => c.kind === "host"), "Docker Engine",
          "No Docker hosts yet. Add one, then start the agent with its .env and compose.yaml.")}
      </Card>
      <Msg msg={w.msg} />

      {settings.error ? <ErrorBox error={settings.error} retry={settings.reload} /> : !settings.data ? <Loading /> :
        <AgentSettings initial={settings.data} onSaved={settings.reload} canWrite={canWrite} />}

      {dlg?.kind === "add" && <AddDialog source={dlg.source} onClose={close} onCreated={(cluster, token) => setDlg({ kind: "token", cluster, source: dlg.source, token, rotated: false })} />}
      {dlg?.kind === "edit" && <EditDialog c={dlg.c} onClose={close} />}
      {dlg?.kind === "delete" && <DeleteDialog c={dlg.c} onClose={close} />}
      {dlg?.kind === "token" && (dlg.source === "host"
        ? <HostTokenDialog {...dlg} serverURL={settings.data?.serverURL ?? ""} onClose={close} />
        : <TokenDialog {...dlg} serverURL={settings.data?.serverURL ?? ""} onClose={close} />)}
    </>
  );
}

function Status({ c }: { c: Cluster }) {
  if (!c.lastSeenAt) return <span className="row" style={{ gap: 6 }}><span className="dot lvl-unknown" aria-hidden />Waiting for first report</span>;
  const stale = Date.now() - new Date(c.lastSeenAt).getTime() > 45 * 60 * 1000;
  return (
    <span className="row" style={{ gap: 6 }}>
      <span style={{ whiteSpace: "nowrap" }}><span className={`dot ${stale ? "lvl-high" : "lvl-ok"}`} aria-hidden /> {ago(c.lastSeenAt)}</span>
      {stale && <Tag tone="warn" title="No report for 45+ minutes (agents push every 15)">stale</Tag>}
      {!stale && (c.events
        ? <Tag tone="ok" title={c.kind === "host" ? "The agent watches Docker events and pushes right after a change" : "The agent watches the cluster's workloads and nodes and pushes right after a change"}>live</Tag>
        : <Tag tone="neutral" title={c.kind === "host"
          ? "The agent only pushes every 15 minutes: its event stream isn't connected (is GET /events allowed by socket-proxy?)"
          : "The agent only pushes every 15 minutes: update the agent image and re-apply agent.yaml so it may watch the cluster"}>polling only</Tag>)}
      {c.otherEngineAt && (c.kind === "host"
        ? <Tag tone="warn" title={`Another Docker engine pushed with this token ${ago(c.otherEngineAt)} and was refused: the token is used on two machines.`}>second engine</Tag>
        : <Tag tone="warn" title={`Another Kubernetes cluster pushed with this token ${ago(c.otherEngineAt)} and was refused: the token Secret is applied in two clusters.`}>second cluster</Tag>)}
      {c.refusedPushes && <Tag tone="warn" title={`${c.refusedPushes.count} pushes refused in the last hour for coming too often`}>pushing too often</Tag>}
    </span>
  );
}

// isFullOwlImage: the saved agent image is the server image (repository named "owl"), set before milestone 14.
function isFullOwlImage(ref: string): boolean {
  const repo = ref.split("@")[0].replace(/:[^/:]*$/, "");
  return repo === "owl" || repo.endsWith("/owl");
}

function AgentSettings({ initial, onSaved, canWrite }: { initial: ServerSettings; onSaved: () => void; canWrite: boolean }) {
  const [v, setV] = useState(initial);
  const w = useWrite();
  const dirty = v.serverURL !== initial.serverURL || v.agentImage !== initial.agentImage;
  const fullImage = isFullOwlImage(initial.agentImage);
  return (
    <Card title="Agent install settings">
      <p className="subtle" style={{ margin: 0 }}>Used in the files Add cluster and Rotate token give you.</p>
      {(!initial.serverURL || !initial.agentImage || fullImage) && (
        <div className="callout warn"><Icon.warn /><span>
          {!initial.serverURL && "No server URL yet: the token Secret will contain a placeholder. "}
          {!initial.agentImage && "No agent image yet: agent.yaml uses owl-agent:dev, which only exists on dev clusters."}
          {fullImage && "This is the full server image (owl). It still works, but agents should run the slim owl-agent image of the same version."}
        </span></div>
      )}
      <form className="grid-2" style={{ gap: 16 }} onSubmit={async (e) => {
        e.preventDefault();
        if (await w.run(() => api.saveSettings(v), "Saved.")) onSaved();
      }}>
        <label className="field">Server URL agents use
          <input className="input mono" placeholder="https://inventory.example.internal" value={v.serverURL} onChange={(e) => setV({ ...v, serverURL: e.target.value })} />
        </label>
        <label className="field">Agent image
          <input className="input mono" placeholder="registry.example.com/devops/owl-agent:0.7.0" value={v.agentImage} onChange={(e) => setV({ ...v, agentImage: e.target.value })} />
        </label>
        <div className="row"><button className="btn primary" disabled={!canWrite || !dirty || w.busy}>Save</button><Msg msg={w.msg} /></div>
      </form>
    </Card>
  );
}

const NEW = "__new";

function AddDialog({ source, onClose, onCreated }: { source: SourceKind; onClose: () => void; onCreated: (cluster: string, token: string) => void }) {
  const { stages } = useAppData();
  const tenants = useApi(api.tenants);
  const [name, setName] = useState("");
  const [stage, setStage] = useState(stages?.[0]?.name ?? "");
  const [newStage, setNewStage] = useState("");
  const [tenant, setTenant] = useState("");
  const [newTenant, setNewTenant] = useState("");
  const w = useWrite();
  const tenantList = tenants.data ?? [];
  const pickedTenant = tenant || tenantList[0]?.name || NEW;
  const finalStage = stage === NEW ? newStage.trim() : stage;
  const finalTenant = pickedTenant === NEW ? newTenant.trim() : pickedTenant;
  const valid = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(name) && finalStage !== "" && finalTenant !== "";

  async function create() {
    // Retrying after a failed create must not trip over the stage the first attempt already added.
    if (stage === NEW) {
      try { await api.addStage(finalStage); }
      catch (e) { if (!(e instanceof ApiError && e.status === 409)) { w.setMsg({ ok: false, text: writeErrorText(e) }); return; } }
    }
    const r = await w.run(() => api.addCluster({ name, kind: source, stage: finalStage, tenant: finalTenant }));
    if (r) onCreated(r.cluster.name, r.token);
  }

  return (
    <Dialog title={source === "host" ? "Add Docker host" : "Add cluster"} onClose={onClose}>
      {source === "host" && <p className="subtle" style={{ margin: 0 }}>A plain Docker / Compose machine. Its agent runs next to a socket proxy that only lets it read container and image lists — Owl never connects to the host.</p>}
      <label className="field">Name
        <input className="input mono" placeholder={source === "host" ? "e.g. aws-gitlab" : "e.g. ds-prod"} value={name} onChange={(e) => setName(e.target.value.toLowerCase())} autoFocus />
        <span className="subtle" style={{ fontWeight: 400 }}>Lowercase letters, digits and “-”. Can't be changed later (history refers to it), and a host stays a host.</span>
      </label>
      <label className="field">Stage
        <select className="select" value={stage} onChange={(e) => setStage(e.target.value)}>
          {stages?.map((s) => <option key={s.name} value={s.name}>{s.name}</option>)}
          <option value={NEW}>+ New stage…</option>
        </select>
      </label>
      {stage === NEW && (
        <label className="field">New stage name (added last — reorder in Settings → Stages & tenants)
          <input className="input" placeholder="e.g. dev" value={newStage} onChange={(e) => setNewStage(e.target.value.toLowerCase())} />
        </label>
      )}
      <label className="field">Tenant
        <select className="select" value={pickedTenant} onChange={(e) => setTenant(e.target.value)}>
          {tenantList.map((t) => <option key={t.name} value={t.name}>{t.name}</option>)}
          <option value={NEW}>+ New tenant…</option>
        </select>
      </label>
      {pickedTenant === NEW && (
        <label className="field">New tenant name
          <input className="input" placeholder="e.g. DS" value={newTenant} onChange={(e) => setNewTenant(e.target.value)} />
        </label>
      )}
      <Msg msg={w.msg} />
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={!valid || w.busy} onClick={create}>Create and show token</button>
      </div>
    </Dialog>
  );
}

function EditDialog({ c, onClose }: { c: Cluster; onClose: () => void }) {
  const { stages } = useAppData();
  const tenants = useApi(api.tenants);
  const [stage, setStage] = useState(c.stage);
  const [tenant, setTenant] = useState(c.tenant);
  const w = useWrite();
  return (
    <Dialog title={`Edit ${c.name}`} onClose={onClose}>
      <label className="field">Stage
        <select className="select" value={stage} onChange={(e) => setStage(e.target.value)}>
          {stages?.map((s) => <option key={s.name} value={s.name}>{s.name}</option>)}
        </select>
      </label>
      <label className="field">Tenant
        <select className="select" value={tenant} onChange={(e) => setTenant(e.target.value)}>
          {(tenants.data ?? [{ name: c.tenant, clusters: 1 }]).map((t) => <option key={t.name} value={t.name}>{t.name}</option>)}
        </select>
      </label>
      <p className="subtle" style={{ margin: 0 }}>The name can't be changed: history and exports refer to it. The agent's token stays valid. New tenants are added in Settings → Stages & tenants.</p>
      <Msg msg={w.msg} />
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={w.busy || (stage === c.stage && tenant === c.tenant)}
          onClick={async () => { if (await w.run(() => api.editCluster(c.name, { stage, tenant }))) onClose(); }}>Save</button>
      </div>
    </Dialog>
  );
}

function DeleteDialog({ c, onClose }: { c: Cluster; onClose: () => void }) {
  const [typed, setTyped] = useState("");
  const w = useWrite();
  async function exportFirst() {
    const data = await w.run(() => api.exportCluster(c.name), "Exported.");
    if (data) download(`cluster-${c.name}-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(data, null, 2), "application/json");
  }
  return (
    <Dialog title={`Delete ${c.name}?`} onClose={onClose}>
      <p style={{ margin: 0 }}>This permanently removes the {c.kind === "host" ? "host" : "cluster"}'s token, current state and <b>full change history</b>. Its agent is rejected right away.</p>
      <div className="callout info"><Icon.info /><span>To cut off an agent but keep the data, use <b>Rotate token</b> instead.</span></div>
      <div className="row">
        <button className="btn" disabled={w.busy} onClick={exportFirst}>Export cluster data (JSON) first</button>
        <span className="subtle" style={{ margin: 0 }}>Settings, workloads, change history.</span>
      </div>
      <label className="field">
        <span>Type <b><i>{c.name}</i></b> to confirm</span>
        <input className="input mono" value={typed} onChange={(e) => setTyped(e.target.value)} aria-label={`Type ${c.name} to confirm`} />
      </label>
      <Msg msg={w.msg} />
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn danger solid" disabled={typed !== c.name || w.busy}
          onClick={async () => { if (await w.run(() => api.deleteCluster(c.name))) onClose(); }}>Delete {c.kind === "host" ? "host" : "cluster"}</button>
      </div>
    </Dialog>
  );
}

/** Shown once after Add cluster / Rotate token. The token exists only in this component's memory. */
export function TokenDialog({ cluster, token, rotated, serverURL, onClose }: {
  cluster: string; token: string; rotated: boolean; serverURL: string; onClose: () => void;
}) {
  const [copied, setCopied] = useState("");
  const ctx = `--context ${cluster}`;
  const secretFile = `agent-secret-${cluster}.yaml`;
  const commands = rotated
    ? `kubectl ${ctx} apply -f ${secretFile}\nkubectl ${ctx} -n owl rollout restart deploy/owl-agent\nrm ${secretFile}`
    : `kubectl ${ctx} apply -f agent.yaml\nkubectl ${ctx} apply -f ${secretFile}\nrm ${secretFile}`;
  async function copy(what: string, text: string) {
    try { await navigator.clipboard.writeText(text); setCopied(what); } catch { setCopied("failed"); }
  }
  return (
    <Dialog title={rotated ? `New token for ${cluster}` : `Install the agent on ${cluster}`}>
      <div className="callout warn"><Icon.warn /><span><b>Shown only once.</b> After you close this, the token can't be seen again. If you lose it, rotate the token.</span></div>
      {!serverURL && <div className="callout warn"><Icon.warn /><span>No server URL is set (Settings → Clusters &amp; hosts), so the Secret contains a placeholder. Edit it before applying.</span></div>}
      <div className="stack">
        <h2>1 · The token Secret</h2>
        <div className="row">
          <button className="btn primary" onClick={() => download(secretFile, agentSecretYAML(serverURL, token))}>Download {secretFile}</button>
          <button className="btn" onClick={() => copy("token", token)}>{copied === "token" ? "Token copied" : "Copy raw token"}</button>
        </div>
        <p className="subtle" style={{ margin: 0 }}>The file is the safe default: typing <code>--from-literal=OWL_TOKEN=…</code> leaves the token in your shell history. Use the raw token if you manage Secrets another way (Sealed Secrets, Vault).</p>
      </div>
      <div className="stack">
        <h2>2 · Apply</h2>
        <pre className="code">{commands}</pre>
        <div className="row">
          <button className="btn small" onClick={() => copy("cmds", commands)}>{copied === "cmds" ? "Commands copied" : "Copy commands"}</button>
          {!rotated && <a className="btn small" href={api.agentManifestURL} download="agent.yaml">Download agent.yaml</a>}
        </div>
        {copied === "failed" && <p className="err-text">Copy failed (the clipboard needs HTTPS or localhost). Select the text instead.</p>}
      </div>
      <div className="callout info"><Icon.info /><span>The cluster shows <b>waiting for first report</b> until the agent checks in (usually under a minute).</span></div>
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button className="btn primary" onClick={() => { if (confirm("Close? The token won't be shown again.")) onClose(); }}>I saved the token — close</button>
      </div>
    </Dialog>
  );
}

/** Shown once after Add host / Rotate token for a Docker host: the .env (token) made here, plus the commands. */
export function HostTokenDialog({ cluster, token, rotated, serverURL, onClose }: {
  cluster: string; token: string; rotated: boolean; serverURL: string; onClose: () => void;
}) {
  const [copied, setCopied] = useState("");
  const base = serverURL || window.location.origin;
  const commands = rotated
    ? `# on ${cluster}, in the agent's directory (e.g. /opt/owl-agent):
# replace the OWL_TOKEN line in .env with the new token, then
docker compose up -d --force-recreate owl-agent`
    : `# on ${cluster}:
sudo mkdir -p /opt/owl-agent && cd /opt/owl-agent
sudo curl -fsSL ${base}${api.hostComposeURL} -o compose.yaml
# copy the downloaded .env here, then set the Docker socket's group:
sudo sed -i "s/^DOCKER_GID=.*/DOCKER_GID=$(stat -c %g /var/run/docker.sock)/" .env
sudo chmod 600 .env
sudo docker compose up -d`;
  async function copy(what: string, text: string) {
    try { await navigator.clipboard.writeText(text); setCopied(what); } catch { setCopied("failed"); }
  }
  return (
    <Dialog title={rotated ? `New token for ${cluster}` : `Install the agent on ${cluster}`}>
      <div className="callout warn"><Icon.warn /><span><b>Shown only once.</b> After you close this, the token can't be seen again. If you lose it, rotate the token.</span></div>
      {!serverURL && <div className="callout warn"><Icon.warn /><span>No server URL is set (Settings → Clusters &amp; hosts), so the .env contains a placeholder. Edit it before starting the agent.</span></div>}
      <div className="stack">
        <h2>1 · The token file (.env)</h2>
        <div className="row">
          <button className="btn primary" onClick={() => download(".env", hostEnvFile(serverURL, token), "text/plain")}>Download .env</button>
          <button className="btn" onClick={() => copy("token", token)}>{copied === "token" ? "Token copied" : "Copy raw token"}</button>
          {!rotated && <a className="btn" href={api.hostComposeURL} download="compose.yaml">Download compose.yaml</a>}
        </div>
        <p className="subtle" style={{ margin: 0 }}>Browsers may save it as <code>env</code> without the dot — rename it to <code>.env</code> next to <code>compose.yaml</code>. It holds the token: keep it <code>chmod 600</code>, never commit it.</p>
      </div>
      <div className="stack">
        <h2>2 · Start the agent</h2>
        <pre className="code">{commands}</pre>
        <div className="row"><button className="btn small" onClick={() => copy("cmds", commands)}>{copied === "cmds" ? "Commands copied" : "Copy commands"}</button></div>
        {copied === "failed" && <p className="err-text">Copy failed (the clipboard needs HTTPS or localhost). Select the text instead.</p>}
      </div>
      <div className="callout info"><Icon.info /><span>The host shows <b>waiting for first report</b> until the agent checks in (within about 30 seconds), then <b>live</b> once it follows Docker events.</span></div>
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button className="btn primary" onClick={() => { if (confirm("Close? The token won't be shown again.")) onClose(); }}>I saved the token — close</button>
      </div>
    </Dialog>
  );
}

// ---------------- stages & tenants ----------------
