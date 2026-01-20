import { useEffect, useRef, useState } from "react";
import {
    CartesianGrid,
    Line,
    LineChart,
    ResponsiveContainer,
    Tooltip,
    XAxis,
    YAxis,
} from "recharts";
import { io } from "socket.io-client";
import "./App.css";

const API = "http://localhost:5000";

function Dashboard() {
    const [alerts, setAlerts] = useState([]);
    const [count, setCount] = useState(0);
    const [stats, setStats] = useState({ ICMP: 0, TCP: 0, UDP: 0, OTHER: 0 });
    const [graph, setGraph] = useState([]);
    const [ip, setIp] = useState("");
    const [status, setStatus] = useState("Disconnected");
    const [idsRunning, setIdsRunning] = useState(false);

    const alertEndRef = useRef(null);

    /* 🔹 WebSocket connection */
    useEffect(() => {
        const socket = io(API, {
            transports: ["websocket"],
            reconnection: true,
        });

        socket.on("connect", () => setStatus("Connected"));
        socket.on("disconnect", () => setStatus("Disconnected"));

        socket.on("alert", (data) => {
            setAlerts((prev) => [...prev.slice(-30), data]);
            setCount((c) => c + 1);

            setStats((s) => ({
                ...s,
                [data.protocol]: (s[data.protocol] || 0) + 1,
            }));

            setGraph((g) => [
                ...g.slice(-14),
                { time: new Date().toLocaleTimeString(), attacks: g.length + 1 },
            ]);
        });

        return () => socket.disconnect();
    }, []);

    /* 🔹 Auto-scroll alerts */
    useEffect(() => {
        alertEndRef.current?.scrollIntoView({ behavior: "smooth" });
    }, [alerts]);

    const severityColor = (sev) => {
        if (sev === "HIGH") return "#ef4444";
        if (sev === "MEDIUM") return "#facc15";
        return "#22c55e";
    };

    return (
        <div className="container">
            <h1>🛡️ NIDS Security Dashboard</h1>

            {/* 🔹 Connection + IDS Status */}
            <div style={{ textAlign: "center", marginBottom: 15 }}>
                Connection:{" "}
                <b style={{ color: status === "Connected" ? "#22c55e" : "#ef4444" }}>
                    {status}
                </b>
                <br />
                IDS Status:{" "}
                <b style={{ color: idsRunning ? "#22c55e" : "#ef4444" }}>
                    {idsRunning ? "ACTIVE (Monitoring Network)" : "STOPPED"}
                </b>
            </div>

            {/* 🔹 Stats */}
            <div className="stats">
                <div className="card glow">
                    Total Attacks
                    <br />
                    <b>{count}</b>
                </div>
                <div className="card">ICMP<br /><b>{stats.ICMP}</b></div>
                <div className="card">TCP<br /><b>{stats.TCP}</b></div>
                <div className="card">UDP<br /><b>{stats.UDP}</b></div>
            </div>

            {/* 🔹 Controls */}
            <div className="buttons">
                <button
                    disabled={idsRunning}
                    style={{
                        background: idsRunning ? "#16a34a" : "#0ea5e9",
                        opacity: idsRunning ? 0.7 : 1,
                        cursor: idsRunning ? "not-allowed" : "pointer",
                    }}
                    onClick={() => {
                        fetch(`${API}/start`, { method: "POST" });
                        setIdsRunning(true);
                    }}
                >
                    {idsRunning ? "IDS RUNNING" : "Start IDS"}
                </button>

                <button
                    disabled={!idsRunning}
                    style={{
                        background: idsRunning ? "#dc2626" : "#64748b",
                        opacity: !idsRunning ? 0.7 : 1,
                        cursor: !idsRunning ? "not-allowed" : "pointer",
                    }}
                    onClick={() => {
                        fetch(`${API}/stop`, { method: "POST" });
                        setIdsRunning(false);
                    }}
                >
                    Stop IDS
                </button>
            </div>

            {/* 🔹 Info Message */}
            {idsRunning && alerts.length === 0 && (
                <div style={{ textAlign: "center", margin: 15, color: "#67e8f9" }}>
                    IDS is running. No suspicious activity detected yet.
                </div>
            )}

            {/* 🔹 Alerts */}
            <div className="alerts">
                {alerts.map((a, i) => (
                    <div
                        key={i}
                        className="alert-card"
                        style={{ borderLeft: `6px solid ${severityColor(a.severity)}` }}
                    >
                        <b>{a.protocol}</b> | <span>{a.severity}</span>
                        <pre>{a.message}</pre>
                    </div>
                ))}
                <div ref={alertEndRef} />
            </div>

            {/* 🔹 Block IP */}
            <div className="block">
                <input
                    placeholder="Attacker IP"
                    value={ip}
                    onChange={(e) => setIp(e.target.value)}
                />
                <button
                    disabled={!ip}
                    onClick={() =>
                        fetch(`${API}/block`, {
                            method: "POST",
                            headers: { "Content-Type": "application/json" },
                            body: JSON.stringify({ ip }),
                        })
                    }
                >
                    Block IP
                </button>
            </div>

            {/* 🔹 Graph */}
            <h2>📈 Attack Timeline</h2>
            <div style={{ width: "100%", height: 300 }}>
                <ResponsiveContainer>
                    <LineChart data={graph}>
                        <CartesianGrid stroke="#334155" />
                        <XAxis dataKey="time" />
                        <YAxis />
                        <Tooltip />
                        <Line
                            dataKey="attacks"
                            stroke="#22d3ee"
                            strokeWidth={3}
                            dot={false}
                        />
                    </LineChart>
                </ResponsiveContainer>
            </div>
        </div>
    );
}

export default Dashboard;
