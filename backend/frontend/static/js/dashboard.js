// =====================================================
// MINI SIEM DASHBOARD
// =====================================================

const API_URL = window.location.origin;

let sourceIPChart = null;
let severityChart = null;
let networkChart = null;

let currentEvents = [];
let currentAlerts = [];
let currentNetwork = [];

const VIEW_TITLES = {
    dashboard: ["Security Dashboard", "Real-time security monitoring"],
    alerts: ["Security Alerts", "Detected threats and brute-force attempts"],
    events: ["Security Events", "All recorded security events"],
    network: ["Network Activity", "Event activity grouped by source IP"]
};


// =====================================================
// NAVIGATION
// =====================================================

function showView(viewName) {

    if (!VIEW_TITLES[viewName]) {
        viewName = "dashboard";
    }

    document.querySelectorAll(".sidebar nav a").forEach(link => {
        link.classList.toggle(
            "active",
            link.dataset.view === viewName
        );
    });

    document.querySelectorAll(".view").forEach(section => {
        section.classList.toggle(
            "active",
            section.id === `view-${viewName}`
        );
    });

    document.getElementById("pageTitle").textContent =
        VIEW_TITLES[viewName][0];

    document.getElementById("pageSubtitle").textContent =
        VIEW_TITLES[viewName][1];
}


document.querySelectorAll(".sidebar nav a").forEach(link => {
    link.addEventListener("click", event => {
        event.preventDefault();
        window.location.hash = link.dataset.view;
        showView(link.dataset.view);
    });
});

window.addEventListener("hashchange", () => {
    showView(window.location.hash.replace("#", ""));
});


// =====================================================
// LOAD DASHBOARD DATA
// =====================================================

async function loadDashboard() {

    try {

        const [eventsResponse, alertsResponse, networkResponse] =
            await Promise.all([
                fetch(`${API_URL}/events`),
                fetch(`${API_URL}/alerts`),
                fetch(`${API_URL}/network`)
            ]);

        if (!eventsResponse.ok) {
            throw new Error("Events API failed");
        }

        if (!alertsResponse.ok) {
            throw new Error("Alerts API failed");
        }

        if (!networkResponse.ok) {
            throw new Error("Network API failed");
        }

        currentEvents = await eventsResponse.json();
        currentAlerts = await alertsResponse.json();
        currentNetwork = await networkResponse.json();

        // ---------------------------------------------
        // DASHBOARD STATS
        // ---------------------------------------------

        document.getElementById("totalEvents").textContent =
            currentEvents.length;

        const highSeverity = currentEvents.filter(event =>
            String(event.severity || "").toUpperCase() === "HIGH"
        ).length;

        document.getElementById("highSeverity").textContent =
            highSeverity;

        const failedLogins = currentEvents.filter(event =>
            isFailedLogin(event.event_type)
        ).length;

        document.getElementById("failedLogins").textContent =
            failedLogins;

        document.getElementById("activeAlerts").textContent =
            currentAlerts.length;

        // ---------------------------------------------
        // RENDER ALL VIEWS
        // ---------------------------------------------

        renderEvents(currentEvents);
        renderAlerts(currentAlerts);
        renderSourceIPChart(currentEvents);
        renderSeverityChart(currentEvents);

        renderAlertsView(currentAlerts);
        renderAllEvents(currentEvents);
        renderNetworkView(currentNetwork);

        setStatus("eventsStatus", "Live");
        setStatus("eventsViewStatus", "Live");
        setStatus("alertsViewStatus", "Live");
        setStatus("networkStatus", "Live");

    }

    catch (error) {

        console.error("Dashboard error:", error);

        setStatus("eventsStatus", "Connection Error");
        setStatus("eventsViewStatus", "Connection Error");
        setStatus("alertsViewStatus", "Connection Error");
        setStatus("networkStatus", "Connection Error");
    }
}

function setStatus(id, text) {
    const element = document.getElementById(id);
    if (element) {
        element.textContent = text;
    }
}

function isFailedLogin(eventType) {
    const type = String(eventType || "").toUpperCase().replace("-", "_");
    return type === "FAILED_LOGIN" ||
           type === "LOGIN_FAILED" ||
           type === "SSH_LOGIN_FAILED";
}

function escapeHTML(value) {

    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

function formatTime(value) {
    if (!value) {
        return "-";
    }
    return String(value).replace("T", " ").slice(0, 19);
}

function severityClass(severity) {
    const level = String(severity || "LOW").toUpperCase();
    if (level === "HIGH") {
        return "severity-high";
    }
    if (level === "MEDIUM") {
        return "severity-medium";
    }
    return "severity-low";
}


// =====================================================
// RECENT EVENTS TABLE (DASHBOARD)
// =====================================================

function renderEvents(events) {

    const table = document.getElementById("eventsTable");

    if (!events || events.length === 0) {

        table.innerHTML = `
            <tr>
                <td colspan="6" class="empty-state">
                    No security events found
                </td>
            </tr>
        `;

        return;
    }

    table.innerHTML = events
        .slice(0, 10)
        .map(event => {

            const severity =
                String(event.severity || "LOW").toUpperCase();

            return `
                <tr>
                    <td>${escapeHTML(formatTime(event.timestamp))}</td>
                    <td>${escapeHTML(event.event_type || "-")}</td>
                    <td>${escapeHTML(event.username || "-")}</td>
                    <td>${escapeHTML(event.source_ip || "-")}</td>
                    <td>${escapeHTML(event.message || "-")}</td>
                    <td class="${severityClass(severity)}">
                        ${escapeHTML(severity)}
                    </td>
                </tr>
            `;

        })
        .join("");
}


// =====================================================
// ALERTS (DASHBOARD)
// =====================================================

function renderAlerts(alerts) {

    const container =
        document.getElementById("alertsContainer");

    container.innerHTML = renderAlertCards(alerts);
}

function renderAlertCards(alerts) {

    if (!alerts || alerts.length === 0) {

        return `
            <div class="empty-state">
                No active security alerts
            </div>
        `;
    }

    return alerts
        .map(alert => {

            const severity =
                String(alert.severity || "HIGH").toUpperCase();

            const cardClass =
                severity === "MEDIUM"
                    ? "alert-card alert-medium"
                    : "alert-card";

            const badgeClass =
                severity === "MEDIUM"
                    ? "severity-badge severity-badge-medium"
                    : "severity-badge severity-badge-high";

            const usersText = alert.targeted_users
                ? `<span>Users: ${escapeHTML(alert.targeted_users.join(", "))}</span>`
                : "";

            return `
                <div class="${cardClass}">
                    <h3>
                        🚨 ${escapeHTML(alert.alert || "Security Alert")}
                    </h3>
                    <div class="alert-details">
                        <span>
                            Category:
                            ${escapeHTML(alert.category || "Security")}
                        </span>
                        <span>IP: ${escapeHTML(alert.source_ip || "-")}</span>
                        <span>
                            Failed attempts:
                            ${escapeHTML(String(alert.failed_attempts || 0))}
                        </span>
                        ${usersText}
                        <span class="${badgeClass}">
                            ${escapeHTML(severity)}
                        </span>
                    </div>
                </div>
            `;

        })
        .join("");
}


// =====================================================
// ALERTS VIEW
// =====================================================

function renderAlertsView(alerts) {

    document.getElementById("alertsTotal").textContent =
        alerts.length;

    document.getElementById("alertsViewContainer").innerHTML =
        renderAlertCards(alerts);
}


// =====================================================
// ALL SECURITY EVENTS VIEW
// =====================================================

function updateEventTypeFilter(events) {

    const select = document.getElementById("eventTypeFilter");
    const selected = select.value;

    const types = Array.from(
        new Set((events || []).map(e => String(e.event_type || "").toUpperCase()).filter(Boolean))
    ).sort();

    select.innerHTML =
        `<option value="">All types</option>` +
        types.map(type => `<option value="${escapeHTML(type)}">${escapeHTML(type)}</option>`).join("");

    if (types.includes(selected)) {
        select.value = selected;
    }
}


function renderAllEvents(events) {

    updateEventTypeFilter(events);

    const table = document.getElementById("allEventsTable");

    const search = document
        .getElementById("eventSearch").value
        .trim()
        .toLowerCase();

    const typeFilter = document
        .getElementById("eventTypeFilter").value;

    const severityFilter = document
        .getElementById("eventSeverityFilter").value;

    const filtered = (events || []).filter(event => {

        const type =
            String(event.event_type || "").toUpperCase();

        const severity =
            String(event.severity || "LOW").toUpperCase();

        if (typeFilter && type !== typeFilter) {
            return false;
        }

        if (severityFilter && severity !== severityFilter) {
            return false;
        }

        if (search) {
            const haystack = [
                event.event_type,
                event.username,
                event.source_ip,
                event.message,
                event.severity
            ].join(" ").toLowerCase();

            if (!haystack.includes(search)) {
                return false;
            }
        }

        return true;
    });

    document.getElementById("eventsTotalLabel").textContent =
        `(${filtered.length} of ${(events || []).length})`;

    if (filtered.length === 0) {

        table.innerHTML = `
            <tr>
                <td colspan="8" class="empty-state">
                    No matching security events
                </td>
            </tr>
        `;

        return;
    }

    table.innerHTML = filtered
        .map(event => {

            const severity =
                String(event.severity || "LOW").toUpperCase();

            return `
                <tr>
                    <td>${escapeHTML(event.id)}</td>
                    <td>${escapeHTML(formatTime(event.timestamp))}</td>
                    <td>${escapeHTML(event.event_type || "-")}</td>
                    <td>${escapeHTML(event.username || "-")}</td>
                    <td>${escapeHTML(event.source_ip || "-")}</td>
                    <td>${escapeHTML(event.message || "-")}</td>
                    <td class="${severityClass(severity)}">
                        ${escapeHTML(severity)}
                    </td>
                    <td>
                        <button type="button" class="delete-btn" data-delete-id="${escapeHTML(event.id)}">Delete</button>
                    </td>
                </tr>
            `;

        })
        .join("");
}


// =====================================================
// NETWORK ACTIVITY VIEW
// =====================================================

function renderNetworkView(network) {

    const data = network || [];

    document.getElementById("networkIPs").textContent = data.length;

    document.getElementById("networkFailed").textContent =
        data.reduce((sum, item) => sum + (item.failed_logins || 0), 0);

    document.getElementById("networkSuccess").textContent =
        data.reduce((sum, item) => sum + (item.successful_logins || 0), 0);

    document.getElementById("networkHigh").textContent =
        data.reduce((sum, item) => sum + (item.high_severity || 0), 0);

    const table = document.getElementById("networkTable");

    if (data.length === 0) {

        table.innerHTML = `
            <tr>
                <td colspan="7" class="empty-state">
                    No network activity found
                </td>
            </tr>
        `;

        renderNetworkChart([]);
        return;
    }

    table.innerHTML = data
        .map(item => `
            <tr>
                <td>${escapeHTML(item.source_ip)}</td>
                <td>${escapeHTML(item.total_events)}</td>
                <td class="severity-high">
                    ${escapeHTML(item.failed_logins)}
                </td>
                <td class="severity-low">
                    ${escapeHTML(item.successful_logins)}
                </td>
                <td>${escapeHTML(item.high_severity)}</td>
                <td>${escapeHTML((item.event_types || []).join(", "))}</td>
                <td>${escapeHTML(formatTime(item.last_seen))}</td>
            </tr>
        `)
        .join("");

    renderNetworkChart(data);
}


// =====================================================
// SOURCE IP CHART
// =====================================================

function renderSourceIPChart(events) {

    if (typeof Chart === "undefined") {
        return;
    }

    const counts = {};

    events.forEach(event => {

        const ip = event.source_ip || "Unknown";

        counts[ip] = (counts[ip] || 0) + 1;
    });

    const canvas =
        document.getElementById("sourceIPChart");

    if (!canvas) {
        return;
    }

    if (sourceIPChart) {
        sourceIPChart.destroy();
    }

    sourceIPChart = new Chart(canvas, {

        type: "bar",

        data: {

            labels: Object.keys(counts),

            datasets: [

                {
                    label: "Events",
                    data: Object.values(counts),
                    backgroundColor: "#3b82f6",
                    borderColor: "#60a5fa",
                    borderWidth: 1
                }

            ]

        },

        options: chartOptions()
    });
}


// =====================================================
// NETWORK CHART
// =====================================================

function renderNetworkChart(network) {

    if (typeof Chart === "undefined") {
        return;
    }

    const canvas =
        document.getElementById("networkChart");

    if (!canvas) {
        return;
    }

    if (networkChart) {
        networkChart.destroy();
    }

    const top = network.slice(0, 10);

    networkChart = new Chart(canvas, {

        type: "bar",

        data: {

            labels: top.map(item => item.source_ip),

            datasets: [
                {
                    label: "Failed Logins",
                    data: top.map(item => item.failed_logins),
                    backgroundColor: "#ef4444"
                },
                {
                    label: "Successful Logins",
                    data: top.map(item => item.successful_logins),
                    backgroundColor: "#10b981"
                },
                {
                    label: "Other Events",
                    data: top.map(item =>
                        Math.max(
                            0,
                            item.total_events -
                            item.failed_logins -
                            item.successful_logins
                        )
                    ),
                    backgroundColor: "#3b82f6"
                }
            ]

        },

        options: {
            ...chartOptions(),
            scales: {
                x: {
                    stacked: true,
                    ticks: { color: "#9ca3af" },
                    grid: { color: "#1f2937" }
                },
                y: {
                    stacked: true,
                    beginAtZero: true,
                    ticks: { color: "#9ca3af" },
                    grid: { color: "#1f2937" }
                }
            }
        }
    });
}


// =====================================================
// SEVERITY CHART
// =====================================================

function renderSeverityChart(events) {

    if (typeof Chart === "undefined") {
        return;
    }

    let high = 0;
    let medium = 0;
    let low = 0;

    events.forEach(event => {

        const severity =
            String(event.severity || "LOW").toUpperCase();

        if (severity === "HIGH") {
            high++;
        }
        else if (severity === "MEDIUM") {
            medium++;
        }
        else {
            low++;
        }

    });

    const canvas =
        document.getElementById("severityChart");

    if (!canvas) {
        return;
    }

    if (severityChart) {
        severityChart.destroy();
    }

    severityChart = new Chart(canvas, {

        type: "doughnut",

        data: {

            labels: ["High", "Medium", "Low"],

            datasets: [
                {
                    data: [high, medium, low],
                    backgroundColor: ["#ef4444", "#f59e0b", "#10b981"],
                    borderWidth: 0
                }
            ]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            plugins: {

                legend: {

                    position: "bottom",

                    labels: {
                        color: "#9ca3af",
                        padding: 20
                    }
                }

            }

        }

    });
}


function chartOptions() {
    return {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: {
                labels: { color: "#9ca3af" }
            }
        },
        scales: {
            x: {
                ticks: { color: "#9ca3af" },
                grid: { color: "#1f2937" }
            },
            y: {
                beginAtZero: true,
                ticks: { color: "#9ca3af" },
                grid: { color: "#1f2937" }
            }
        }
    };
}


// =====================================================
// ADD / DELETE / EXPORT EVENTS
// =====================================================

async function addEventRequest(payload) {

    const response = await fetch(`${API_URL}/events`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
    });

    if (!response.ok) {
        throw new Error("Failed to add event");
    }

    return response.json();
}

function setAddStatus(text) {
    document.getElementById("addEventStatus").textContent = text;
}

async function handleAddEvent(event) {

    event.preventDefault();

    const payload = {
        event_type: document.getElementById("newEventType").value.trim(),
        username: document.getElementById("newEventUsername").value.trim() || null,
        source_ip: document.getElementById("newEventIp").value.trim(),
        message: document.getElementById("newEventMessage").value.trim(),
        severity: document.getElementById("newEventSeverity").value
    };

    if (!payload.message) {
        payload.message = `${payload.event_type} event from ${payload.source_ip}`;
    }

    try {

        setAddStatus("Adding event...");
        await addEventRequest(payload);
        setAddStatus("✅ Event added.");
        document.getElementById("newEventMessage").value = "";
        await loadDashboard();

    } catch (error) {
        setAddStatus("❌ Could not add event. Check API connection.");
    }
}

async function simulateBruteForce() {

    const sourceIp =
        document.getElementById("newEventIp").value.trim() || "203.0.113.77";

    const usernames = ["admin", "root", "guest", "test", "admin"];

    try {

        setAddStatus("Simulating brute-force attack...");

        for (let i = 0; i < usernames.length; i++) {

            const ts = new Date(Date.now() - (usernames.length - i) * 2000).toISOString();

            await addEventRequest({
                event_type: "FAILED_LOGIN",
                username: usernames[i],
                source_ip: sourceIp,
                message: `Failed SSH login attempt (${i + 1}/5)`,
                severity: "HIGH",
                timestamp: ts
            });
        }

        document.getElementById("newEventIp").value = "";
        setAddStatus(`✅ Simulated 5 failed logins from ${sourceIp}. Check Alerts tab.`);
        await loadDashboard();

    } catch (error) {
        setAddStatus("❌ Simulation failed. Check API connection.");
    }
}

async function deleteEventById(id) {

    if (!window.confirm(`Delete event #${id}?`)) {
        return;
    }

    const response = await fetch(`${API_URL}/events/${id}`, { method: "DELETE" });

    if (!response.ok) {
        window.alert("Could not delete event.");
        return;
    }

    await loadDashboard();
}

async function clearAllEvents() {

    if (!window.confirm("Delete ALL security events? This cannot be undone.")) {
        return;
    }

    const response = await fetch(`${API_URL}/events`, { method: "DELETE" });

    if (!response.ok) {
        window.alert("Could not clear events.");
        return;
    }

    await loadDashboard();
}

function filterEventsList(events) {

    const search = document
        .getElementById("eventSearch").value
        .trim()
        .toLowerCase();

    const typeFilter = document.getElementById("eventTypeFilter").value;
    const severityFilter = document.getElementById("eventSeverityFilter").value;

    return (events || []).filter(event => {

        const type = String(event.event_type || "").toUpperCase();
        const severity = String(event.severity || "LOW").toUpperCase();

        if (typeFilter && type !== typeFilter) {
            return false;
        }

        if (severityFilter && severity !== severityFilter) {
            return false;
        }

        if (search) {
            const haystack = [
                event.event_type,
                event.username,
                event.source_ip,
                event.message,
                event.severity
            ].join(" ").toLowerCase();

            if (!haystack.includes(search)) {
                return false;
            }
        }

        return true;
    });
}

function exportEventsCsv() {

    const rows = filterEventsList(currentEvents);

    const header = ["ID", "Timestamp", "Type", "Username", "Source IP", "Message", "Severity"];

    const escapeCsv = value => `"${String(value ?? "").replace(/"/g, '""')}"`;

    const lines = [header.map(escapeCsv).join(",")];

    rows.forEach(event => {
        lines.push([
            event.id,
            formatTime(event.timestamp),
            event.event_type,
            event.username || "",
            event.source_ip || "",
            event.message || "",
            event.severity || ""
        ].map(escapeCsv).join(","));
    });

    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");
    link.href = url;
    link.download = `mini-siem-events-${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
}


// =====================================================
// EVENT LISTENERS
// =====================================================

document
    .getElementById("refreshBtn")
    .addEventListener("click", loadDashboard);

["eventSearch", "eventTypeFilter", "eventSeverityFilter"]
    .forEach(id => {
        document.getElementById(id).addEventListener("input", () => {
            renderAllEvents(currentEvents);
        });
    });

document
    .getElementById("addEventForm")
    .addEventListener("submit", handleAddEvent);

document
    .getElementById("simulateBtn")
    .addEventListener("click", simulateBruteForce);

document
    .getElementById("exportCsvBtn")
    .addEventListener("click", exportEventsCsv);

document
    .getElementById("clearEventsBtn")
    .addEventListener("click", clearAllEvents);

document
    .getElementById("allEventsTable")
    .addEventListener("click", event => {
        const btn = event.target.closest("[data-delete-id]");
        if (btn) {
            deleteEventById(btn.dataset.deleteId);
        }
    });


// =====================================================
// INITIAL LOAD
// =====================================================

showView(window.location.hash.replace("#", ""));
loadDashboard();

setInterval(loadDashboard, 10000);
