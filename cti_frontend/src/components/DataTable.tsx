import React from "react";

type Props = {
  columns: { key: string; label: string; render?: (row:any)=>React.ReactNode }[];
  rows: any[];
  empty?: string;
};

export default function DataTable({ columns, rows, empty="No data" }: Props) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>{columns.map(c=> <th key={c.key}>{c.label}</th>)}</tr>
        </thead>
        <tbody>
          {rows.length===0 ? (
            <tr><td colSpan={columns.length} style={{padding:16}}>{empty}</td></tr>
          ) : rows.map((r, i)=>(
            <tr key={i}>
              {columns.map(c=><td key={c.key}>{c.render? c.render(r) : (r as any)[c.key]}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
