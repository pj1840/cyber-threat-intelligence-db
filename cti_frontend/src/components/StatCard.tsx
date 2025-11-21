export default function StatCard({ label, value }: {label:string; value:string|number}) {
  return (
    <div className="card">
      <div className="help">{label}</div>
      <div className="stat">{value}</div>
    </div>
  );
}
