import React from 'react';
import {reportTotals} from '../lib/passive.ts';

export function FrameworkReport({records}: {records: {framework?: string; status?: string; count?: number}[]}) {
  const totals = reportTotals(records);
  if (!totals.some(row => row.total)) return null;
  return <section className="framework-report">
    <h2>Garak and PyRIT</h2>
    <table aria-label="Recorded observations by framework">
      <thead><tr><th>Engine</th><th>Records</th><th>Verified</th><th>Review</th></tr></thead>
      <tbody>{totals.map(row => <tr key={row.name}>
        <th scope="row">{row.name}</th>
        {row.total ? <><td>{row.total}</td><td>{row.verified}</td><td>{row.review}</td></> :
          <td colSpan={3}>No records</td>}
      </tr>)}</tbody>
    </table>
    <p className="muted">Counts are per observation. Several observations can support one finding. Follow-ups and verification stages are separate.</p>
  </section>;
}
