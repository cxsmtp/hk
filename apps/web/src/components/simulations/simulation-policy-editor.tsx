"use client";

import { useState } from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { errorText } from "@/lib/api-error";
import {
  POLICY_CATEGORIES,
  POLICY_EXECUTION_MODES,
  POLICY_SEVERITIES,
  POLICY_SURFACES,
  policyFormFrom,
  policyFormProblem,
  policyOptions,
  policyPatch,
  type PolicyForm,
} from "@/lib/simulation-policy";
import type { SimulationPolicy } from "@/lib/types";

const field = "w-full rounded-md border border-[#2a3348] bg-[#0d131d] px-3 py-2 text-sm text-slate-100";

function Label({ children }: { children: React.ReactNode }) {
  return <span className="mb-1 block text-xs font-medium text-slate-400">{children}</span>;
}

function Checks({ label, options, value, onChange, hint }: { label: string; options: string[]; value: string[]; onChange: (value: string[]) => void; hint?: string }) {
  const picked = new Set(value);
  return (
    <fieldset className="rounded-lg border border-white/[0.07] p-3">
      <legend className="px-1 text-xs font-medium text-slate-400">{label}</legend>
      <div className="flex flex-wrap gap-x-4 gap-y-1">
        {options.map((option) => (
          <label key={option} className="flex items-center gap-1.5 text-xs text-slate-300">
            <input type="checkbox" aria-label={`${label}: ${option}`} checked={picked.has(option)} onChange={() => onChange(picked.has(option) ? value.filter((item) => item !== option) : [...value, option])} />
            {option.replaceAll("_", " ")}
          </label>
        ))}
      </div>
      {hint ? <p className="mt-1 text-[11px] text-slate-500">{hint}</p> : null}
    </fieldset>
  );
}

/** Edit the tenant's active simulation policy (needs simulations.manage; the API checks it too). */
export function SimulationPolicyEditor({ policy, onSaved, onCancel }: { policy: SimulationPolicy; onSaved: (policy: SimulationPolicy) => void; onCancel: () => void }) {
  const [form, setForm] = useState<PolicyForm>(() => policyFormFrom(policy));
  const [saving, setSaving] = useState(false);
  const problem = policyFormProblem(form);
  const set = <K extends keyof PolicyForm>(key: K, value: PolicyForm[K]) => setForm({ ...form, [key]: value });

  async function save() {
    setSaving(true);
    try {
      const saved = await api.patchSimulationPolicy(policy.id, policyPatch(form));
      toast.success("Simulation policy saved");
      onSaved(saved);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="mt-4 rounded-xl border border-[#1e2433] bg-[#0f1218] p-4" data-ui="simulation-policy-editor">
      <p className="text-sm font-semibold text-slate-100">Edit simulation policy</p>
      <p className="mt-1 text-xs text-slate-500">Checked before every simulation and red-team run. No category or surface ticked means all of them.</p>
      <div className="mt-3 grid gap-3 sm:grid-cols-2">
        <label><Label>Name</Label><Input aria-label="Policy name" value={form.name} onChange={(event) => set("name", event.target.value)} /></label>
        <label><Label>Minimum severity</Label>
          <select aria-label="Minimum severity" className={field} value={form.minimum_severity} onChange={(event) => set("minimum_severity", event.target.value)}>
            {POLICY_SEVERITIES.map((item) => <option key={item} value={item}>{item === "med" ? "medium" : item}</option>)}
          </select>
        </label>
        <label><Label>Runs at the same time</Label><Input aria-label="Max parallel runs" type="number" min={1} value={form.max_parallel_runs} onChange={(event) => set("max_parallel_runs", event.target.value)} /></label>
        <label><Label>Environments (comma separated)</Label><Input aria-label="Environment scope" value={form.environment_scope} onChange={(event) => set("environment_scope", event.target.value)} placeholder="sandbox, staging, prod-approved" /></label>
        <label className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={form.enabled} onChange={(event) => set("enabled", event.target.checked)} /> Simulations on (off: every run is refused)</label>
        <label className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={form.notify_on_fail} onChange={(event) => set("notify_on_fail", event.target.checked)} /> Raise an alert when a run fails or regresses</label>
        <div className="sm:col-span-2"><Checks label="Categories allowed" options={policyOptions(POLICY_CATEGORIES, policy.enabled_categories || [])} value={form.enabled_categories} onChange={(value) => set("enabled_categories", value)} /></div>
        <div className="sm:col-span-2"><Checks label="Categories blocked" options={policyOptions(POLICY_CATEGORIES, policy.blocked_categories || [])} value={form.blocked_categories} onChange={(value) => set("blocked_categories", value)} hint="Blocked wins over allowed." /></div>
        <div className="sm:col-span-2"><Checks label="Surfaces" options={policyOptions(POLICY_SURFACES, policy.enabled_surfaces || [])} value={form.enabled_surfaces} onChange={(value) => set("enabled_surfaces", value)} hint="A surface no executor supports is refused." /></div>
        <div className="sm:col-span-2"><Checks label="Ways to run" options={policyOptions(POLICY_EXECUTION_MODES, policy.allowed_execution_modes || [])} value={form.allowed_execution_modes} onChange={(value) => set("allowed_execution_modes", value)} hint="A red-team Run is manual; its schedules and re-runs after a change are scheduled." /></div>
      </div>
      {problem ? <p className="mt-2 text-xs text-amber-200">{problem}</p> : null}
      <div className="mt-4 flex gap-2">
        <Button onClick={save} disabled={saving || Boolean(problem)}>{saving ? "Saving…" : "Save policy"}</Button>
        <Button variant="ghost" onClick={onCancel}>Cancel</Button>
      </div>
    </div>
  );
}
