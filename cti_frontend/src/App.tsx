import { BrowserRouter, Routes, Route, NavLink } from "react-router-dom";
import Dashboard from "./pages/Dashboard";
import Entities from "./pages/Entities";
import RegisterAttack from "./pages/RegisterAttack";
import "./styles.css";
import Demo from "./pages/Demo"; // already imported ✅

export default function App() {
  return (
    <BrowserRouter>
      <header className="header">
        <div className="container" style={{ display:"flex", gap:16, alignItems:"center" }}>
          {/* (Optional) make title clickable to dashboard:
          <NavLink to="/" className="title">SENTINEL-X</NavLink> */}
          <div className="title">SENTINEL-X</div>
          <nav style={{ display:"flex", gap:12 }}>
            <NavItem to="/">Dashboard</NavItem>
            <NavItem to="/entities">Entities</NavItem>
            <NavItem to="/register">Register Attack</NavItem>
            <NavItem to="/demo">Demo</NavItem> {/* ➕ new */}
          </nav>
        </div>
      </header>

      <Routes>
        <Route path="/" element={<Dashboard/>}/>
        <Route path="/entities" element={<Entities/>}/>
        <Route path="/register" element={<RegisterAttack/>}/>
        <Route path="/demo" element={<Demo/>}/> {/* ➕ new */}
      </Routes>
    </BrowserRouter>
  );
}

function NavItem({to, children}:{to:string; children:any}) {
  return (
    <NavLink
      to={to}
      style={({isActive})=>({
        textDecoration:"none",
        color: isActive ? "#ffffff" : "#b0b0b0", // light grey → white
        fontWeight: isActive ? 700 : 500
      })}
    >
      {children}
    </NavLink>
  );
}
