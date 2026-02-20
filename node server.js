/**
 * ============================================================================
 * 🔥 PASSWORD CTF CHALLENGE - PROFESSIONAL SERVER 🔥
 * ============================================================================
 * Architecture: Node.js + Express + SQLite3
 * Description: A fully functional, secure, single-file server for a Password CTF.
 * Features:
 * - Server-side scoring (Client cannot cheat!)
 * - SQLite global database (Persistent leaderboard)
 * - Prepared statements (Prevents SQL Injection)
 * - Custom Rate Limiting (Prevents leaderboard spam/brute forcing)
 * - Hidden CTF Flags in HTTP Headers
 * - Cyberpunk-themed UI embedded dynamically
 * ============================================================================
 */

const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// ============================================================================
// 1. DATABASE SETUP (SQLite)
// ============================================================================
// Using a local file database so scores persist after restarts
const db = new sqlite3.Database('./ctf_database.sqlite', (err) => {
    if (err) console.error('❌ Database connection error:', err.message);
    else console.log('✅ Connected to SQLite database.');
});

// Initialize the Leaderboard Table
db.run(`
    CREATE TABLE IF NOT EXISTS leaderboard (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        score INTEGER NOT NULL,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
    )
`);

// ============================================================================
// 2. SERVER SECURITY & MIDDLEWARE
// ============================================================================
app.use(express.json()); // Parse JSON bodies
app.use(express.urlencoded({ extended: true }));

// Basic Rate Limiter (Memory-based) to stop API spam
const requestCounts = new Map();
const RATE_LIMIT_WINDOW = 60000; // 1 minute
const MAX_REQUESTS = 10;

app.use((req, res, next) => {
    // Inject a hidden CTF flag for curious hackers looking at network tabs!
    res.setHeader('X-CTF-Flag', 'FLAG{n3v3r_trust_th3_cli3nt_s1d3}');
    
    // Rate Limiting Logic
    const ip = req.ip || req.connection.remoteAddress;
    const now = Date.now();
    if (!requestCounts.has(ip)) {
        requestCounts.set(ip, { count: 1, timer: now });
        next();
    } else {
        const data = requestCounts.get(ip);
        if (now - data.timer > RATE_LIMIT_WINDOW) {
            requestCounts.set(ip, { count: 1, timer: now });
            next();
        } else if (data.count >= MAX_REQUESTS) {
            return res.status(429).json({ error: "Too many requests. Slow down, hacker." });
        } else {
            data.count++;
            next();
        }
    }
});

// ============================================================================
// 3. SERVER-SIDE SCORING LOGIC
// ============================================================================
// NEVER do this on the frontend in a CTF. Always calculate on the server.
function calculateScore(password) {
    if (typeof password !== 'string' || password.length === 0) return 0;
    
    let score = 0;
    let length = password.length;

    // Base length multiplier
    score += length * 4;

    // Character set bonuses
    const hasLower = /[a-z]/.test(password);
    const hasUpper = /[A-Z]/.test(password);
    const hasNum = /[0-9]/.test(password);
    const hasSym = /[^A-Za-z0-9]/.test(password);

    if (hasLower) score += 10;
    if (hasUpper) score += 15;
    if (hasNum) score += 15;
    if (hasSym) score += 25;

    // Variety multiplier
    let variety = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasNum ? 1 : 0) + (hasSym ? 1 : 0);
    score += variety * 10;

    // Entropy calculation (The math you had, secured on the server)
    let uniqueChars = new Set(password).size;
    if (uniqueChars > 0) {
        score += Math.floor(length * Math.log2(uniqueChars));
    }

    // Penalties
    const common = ["password", "123456", "qwerty", "letmein", "admin"];
    if (common.includes(password.toLowerCase())) score -= 50;
    if (/(.)\1{2,}/.test(password)) score -= 20;

    return Math.max(score, 0); // Score cannot be negative
}

function getStrengthLabel(score) {
    if (score < 40) return "❌ Very Weak";
    if (score < 80) return "⚠️ Weak";
    if (score < 120) return "🟡 Medium";
    if (score < 160) return "🟢 Strong";
    return "🔥 Elite";
}

// ============================================================================
// 4. API ENDPOINTS (The "Backend")
// ============================================================================

// Submit a new password attempt
app.post('/api/submit', (req, res) => {
    let { name, password } = req.body;

    // Input Validation
    if (!name || !password) {
        return res.status(400).json({ error: "Name and password are required." });
    }
    
    // Sanitize name to prevent XSS on the leaderboard
    name = name.substring(0, 20).replace(/</g, "&lt;").replace(/>/g, "&gt;");
    if (password.length > 100) {
        return res.status(400).json({ error: "Password too long for server to process." });
    }

    const score = calculateScore(password);
    const label = getStrengthLabel(score);

    // Save to database using parameterized queries (Stops SQL injection)
    db.run(`INSERT INTO leaderboard (name, score) VALUES (?, ?)`, [name, score], function(err) {
        if (err) {
            console.error("DB Insert Error:", err);
            return res.status(500).json({ error: "Database error" });
        }
        
        // Fetch the updated top 10 to send back immediately
        db.all(`SELECT name, score FROM leaderboard ORDER BY score DESC LIMIT 10`, [], (err, rows) => {
            if (err) return res.status(500).json({ error: "Database error" });
            res.json({ score, label, leaderboard: rows });
        });
    });
});

// Fetch current leaderboard
app.get('/api/leaderboard', (req, res) => {
    db.all(`SELECT name, score FROM leaderboard ORDER BY score DESC LIMIT 10`, [], (err, rows) => {
        if (err) {
            return res.status(500).json({ error: "Database error fetching leaderboard" });
        }
        res.json({ leaderboard: rows });
    });
});

// ============================================================================
// 5. THE FRONTEND (Injected dynamically)
// ============================================================================
app.get('/', (req, res) => {
    res.send(`
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Password CTF Challenge</title>
<style>
    /* Professional Cyberpunk Styling */
    :root {
        --bg-color: #0a0a0c;
        --accent-red: #ff2a2a;
        --accent-glow: rgba(255, 42, 42, 0.6);
        --text-main: #f0f0f0;
        --border-color: #333;
    }
    
    body {
        font-family: 'Courier New', Courier, monospace;
        background-color: var(--bg-color);
        color: var(--text-main);
        text-align: center;
        padding: 20px;
        margin: 0;
        background-image: 
            linear-gradient(rgba(10, 10, 12, 0.9), rgba(10, 10, 12, 0.9)),
            url('data:image/svg+xml;utf8,<svg width="40" height="40" xmlns="http://www.w3.org/2000/svg"><rect width="40" height="40" fill="none"/><circle cx="20" cy="20" r="1" fill="%23333"/></svg>');
    }

    .container {
        max-width: 800px;
        margin: 0 auto;
        padding: 30px;
        border: 1px solid var(--border-color);
        background: rgba(0, 0, 0, 0.7);
        box-shadow: 0 0 20px rgba(0,0,0,0.8);
        border-radius: 8px;
    }

    h1 {
        color: var(--accent-red);
        text-shadow: 0 0 10px var(--accent-glow);
        font-size: 2.5em;
        margin-bottom: 5px;
    }

    p { color: #888; margin-bottom: 30px; }

    .input-group { margin-bottom: 20px; }

    input {
        padding: 12px;
        margin: 5px;
        width: 80%;
        max-width: 300px;
        font-size: 16px;
        background: #111;
        border: 1px solid var(--accent-red);
        color: white;
        outline: none;
        transition: box-shadow 0.3s;
    }

    input:focus {
        box-shadow: 0 0 10px var(--accent-glow);
    }

    button {
        padding: 12px 25px;
        font-size: 16px;
        background: transparent;
        color: var(--accent-red);
        border: 2px solid var(--accent-red);
        cursor: pointer;
        font-weight: bold;
        transition: all 0.3s;
        text-transform: uppercase;
        letter-spacing: 1px;
    }

    button:hover {
        background: var(--accent-red);
        color: white;
        box-shadow: 0 0 15px var(--accent-glow);
    }

    .score-display {
        font-size: 24px;
        margin: 25px 0;
        padding: 15px;
        border: 1px dashed var(--border-color);
        min-height: 30px;
    }

    /* Leaderboard Styling */
    table {
        margin: 0 auto;
        border-collapse: collapse;
        width: 100%;
        max-width: 600px;
        background: #151515;
    }

    th, td {
        border: 1px solid var(--border-color);
        padding: 12px;
        text-align: center;
    }

    th {
        background: var(--accent-red);
        color: white;
        text-transform: uppercase;
        letter-spacing: 1px;
    }

    tr:nth-child(even) { background: #1a1a1a; }
    
    .rank-1 { color: gold; font-weight: bold; text-shadow: 0 0 5px rgba(255,215,0,0.5); }
    .rank-2 { color: silver; font-weight: bold; }
    .rank-3 { color: #cd7f32; font-weight: bold; }

    #error-msg { color: var(--accent-red); font-size: 14px; height: 20px; }

    /* Terminal blinking cursor effect */
    .blink { animation: blinker 1s linear infinite; }
    @keyframes blinker { 50% { opacity: 0; } }
</style>
</head>
<body>

<div class="container">
    <h1>🔥 PASSWORD CTF <span class="blink">_</span></h1>
    <p>Crack the algorithm. Achieve maximum entropy. Dominate the global database.</p>

    <div class="input-group">
        <input type="text" id="playerName" placeholder="Hacker Alias" maxlength="20" autocomplete="off">
    </div>
    <div class="input-group">
        <input type="password" id="passwordInput" placeholder="Enter Payload (Password)" autocomplete="off">
    </div>
    
    <div id="error-msg"></div>

    <button onclick="submitPassword()" id="submitBtn">Execute >_</button>

    <div class="score-display" id="result">Awaiting input...</div>

    <h2>🏆 GLOBAL LEADERBOARD</h2>
    <table>
        <thead>
            <tr>
                <th>Rank</th>
                <th>Alias</th>
                <th>Score</th>
            </tr>
        </thead>
        <tbody id="leaderboard">
            <tr><td colspan="3">Loading secure database...</td></tr>
        </tbody>
    </table>
</div>

<script>
    // Frontend Javascript: Communicates with the Node.js API
    
    async function submitPassword() {
        const nameInput = document.getElementById("playerName");
        const passInput = document.getElementById("passwordInput");
        const resultDiv = document.getElementById("result");
        const errorDiv = document.getElementById("error-msg");
        const btn = document.getElementById("submitBtn");

        const name = nameInput.value.trim();
        const password = passInput.value;

        if (!name || !password) {
            errorDiv.innerText = "Error: Alias and Payload are required.";
            return;
        }

        errorDiv.innerText = "";
        btn.disabled = true;
        btn.innerText = "Processing...";
        resultDiv.innerHTML = "<span class='blink'>Transmitting to server...</span>";

        try {
            const response = await fetch('/api/submit', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name, password })
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || "Server error");
            }

            // Display results
            resultDiv.innerHTML = \`Score: <strong style="color:var(--accent-red)">\${data.score}</strong> | Class: \${data.label}\`;
            
            // Clear password for safety, keep name
            passInput.value = "";
            
            // Update table
            renderLeaderboard(data.leaderboard);

        } catch (err) {
            resultDiv.innerHTML = "❌ Transmission Failed";
            errorDiv.innerText = err.message;
        } finally {
            btn.disabled = false;
            btn.innerText = "Execute >_";
        }
    }

    async function loadLeaderboard() {
        try {
            const response = await fetch('/api/leaderboard');
            const data = await response.json();
            if (response.ok) {
                renderLeaderboard(data.leaderboard);
            }
        } catch (err) {
            console.error("Failed to load leaderboard");
        }
    }

    function renderLeaderboard(scores) {
        const board = document.getElementById("leaderboard");
        board.innerHTML = "";

        if (scores.length === 0) {
            board.innerHTML = "<tr><td colspan='3'>Database empty. Be the first.</td></tr>";
            return;
        }

        scores.forEach((entry, index) => {
            let rankClass = "";
            if (index === 0) rankClass = "rank-1";
            else if (index === 1) rankClass = "rank-2";
            else if (index === 2) rankClass = "rank-3";

            board.innerHTML += \`
                <tr class="\${rankClass}">
                    <td>\${index + 1}</td>
                    <td>\${entry.name}</td>
                    <td>\${entry.score}</td>
                </tr>
            \`;
        });
    }

    // Initialize on load
    window.onload = loadLeaderboard;
    
    // Allow pressing "Enter" to submit
    document.getElementById("passwordInput").addEventListener("keypress", function(event) {
        if (event.key === "Enter") {
            event.preventDefault();
            submitPassword();
        }
    });
</script>
</body>
</html>
    `);
});

// ============================================================================
// 6. START THE SERVER
// ============================================================================
app.listen(PORT, () => {
    console.log('\n=============================================');
    console.log('🔥 CTF SERVER ONLINE 🔥');
    console.log(\`🚀 Access the challenge at: http://localhost:\${PORT}\`);
    console.log('🛡️  Server-side scoring enabled.');
    console.log('💾 SQLite Database active.');
    console.log('=============================================\n');
});