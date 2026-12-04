import { useState } from "react";

const EVIDENCE_VIEWS = [
  ["full", "Recorded subject and full body"],
  ["without_subject", "Full body with subject removed"],
  ["short_body", "Recorded subject and first 160 characters of the body"],
  ["short_body_without_subject", "First 160 characters of the body only"],
];

const REVIEW_POLICIES = [
  ["margin", "Score margin"],
  ["margin_disagreement", "Score margin and model disagreement"],
  ["evidence_aware", "Score margin, disagreement, and evidence availability"],
];

export default function EvidenceAvailabilityBenchmark({ report, releaseModelHash }) {
  const [view, setView] = useState("full");
  const policies = REVIEW_POLICIES.map(([key, name]) => ({
    key,
    name,
    results: report?.models?.[key]?.views?.[view],
  })).filter(({ results }) => results);

  if (!policies.length) return null;

  const sampleSize = policies[0].results.n;
  const historicalBuild = releaseModelHash && report.model_sha256 !== releaseModelHash;

  return (
    <section className="crt-panel p-4 sm:p-5" aria-labelledby="evidence-availability-title">
      <h2 id="evidence-availability-title" className="font-mono-hud text-base font-bold text-white">
        How missing evidence changes email triage
      </h2>
      <p className="mt-1 text-sm text-slate-300">
        Compare three review policies on the same {sampleSize.toLocaleString()} archived emails.
        The evidence-aware policy checks whether the subject is present and how much body text is available.
      </p>

      <label className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-2 text-xs text-slate-200">
        Email evidence available
        <select
          className="max-w-full border border-white/25 bg-slate-950 px-2.5 py-2 text-xs text-white focus-visible:outline-2 focus-visible:outline-offset-2"
          value={view}
          onChange={(event) => setView(event.target.value)}
        >
          {EVIDENCE_VIEWS.map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select>
      </label>

      <div className="mt-3 overflow-x-auto" role="region" aria-label="Email triage results" tabIndex={0}>
        <table className="w-full min-w-[30rem] text-left text-sm tabular-nums">
          <thead className="border-b border-white/20 text-xs text-slate-300">
            <tr>
              <th scope="col" className="py-2 pr-3">Review policy</th>
              <th scope="col" className="px-2 py-2 text-right">Phishing flagged</th>
              <th scope="col" className="px-2 py-2 text-right">Benign flagged</th>
              <th scope="col" className="px-2 py-2 text-right">Sent to review</th>
            </tr>
          </thead>
          <tbody className="text-slate-200">
            {policies.map(({ key, name, results }) => (
              <tr key={key} className="border-b border-white/10">
                <th scope="row" className="py-2.5 pr-3 text-xs font-medium">{name}</th>
                <td className="whitespace-nowrap px-2 py-2.5 text-right">{results.true_flags} / {results.positives}</td>
                <td className="whitespace-nowrap px-2 py-2.5 text-right">{results.false_flags} / {results.benign}</td>
                <td className="whitespace-nowrap px-2 py-2.5 text-right">{results.reviews} / {results.n}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <p className="mt-3 text-xs text-slate-400">
        Exploratory results from a campaign-grouped holdout{historicalBuild ? " using an earlier model build" : ""}.
        Each policy targeted a 5% review rate during tuning. Review rates on held-out messages vary by input.
      </p>
    </section>
  );
}
