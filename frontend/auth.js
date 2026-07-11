// ---------- Shared auth helpers ----------
// Tokens are stored in localStorage (not cookies), since the frontend
// (opened via a local static server or file://) and the Flask API
// (localhost:5000) are different origins. This avoids cross-origin
// cookie/session complications entirely.

const AUTH_API = "http://localhost:5000/api";
const TOKEN_KEY = "brec_token";
const USER_KEY = "brec_user";

function getToken() {
    return localStorage.getItem(TOKEN_KEY);
}

function getStoredUser() {
    const raw = localStorage.getItem(USER_KEY);
    return raw ? JSON.parse(raw) : null;
}

function saveSession(token, user) {
    localStorage.setItem(TOKEN_KEY, token);
    localStorage.setItem(USER_KEY, JSON.stringify(user));
}

function clearSession() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
}

function logout() {
    clearSession();
    window.location.href = "login.html";
}

// Include this in fetch() headers for any request that needs auth,
// e.g. fetch(url, { headers: { ...authHeader() } })
function authHeader() {
    const token = getToken();
    return token ? { "Authorization": "Bearer " + token } : {};
}

// Renders the login/signup or "Hi, name / Log out" area in the navbar.
// Expects an element with id="authArea" somewhere on the page.
function renderAuthArea() {
    const el = document.getElementById("authArea");
    if (!el) return;

    const user = getStoredUser();

    if (user) {
        el.innerHTML = `
            <span style="color:#374151; font-weight:600;">Hi, ${user.name}</span>
            <a href="#" id="logoutLink">Log out</a>
        `;
        document.getElementById("logoutLink").addEventListener("click", (e) => {
            e.preventDefault();
            logout();
        });
    } else {
        el.innerHTML = `
            <a href="login.html">Log in</a>
            <a href="register.html" style="color:#0f766e; font-weight:700;">Sign up</a>
        `;
    }
}

// Fills in the "My Shelf" badge count in the navbar, if present on the page.
// Silently does nothing if the user isn't logged in or the element is missing.
async function updateShelfBadge() {
    const badge = document.getElementById("shelfCount");
    if (!badge) return;

    const user = getStoredUser();
    if (!user) {
        badge.style.display = "none";
        return;
    }

    try {
        const res = await fetch(`${AUTH_API}/shelf`, { headers: { ...authHeader() } });
        if (!res.ok) return;
        const items = await res.json();
        badge.textContent = items.length;
        badge.style.display = items.length ? "inline-block" : "none";
    } catch (err) {
        console.error("Failed to load shelf count:", err);
    }
}

// Call this at the top of any page that should only be viewed while logged
// in (e.g. myshelf.html). Redirects to login.html if there's no session.
function requireLogin() {
    if (!getStoredUser()) {
        window.location.href = "login.html";
    }
}

document.addEventListener("DOMContentLoaded", () => {
    renderAuthArea();
    updateShelfBadge();
});