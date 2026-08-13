// =====================================================
// MINI SIEM DASHBOARD
// =====================================================

const API_URL = window.location.origin;

let sourceIPChart = null;
let severityChart = null;


// =====================================================
// LOAD DASHBOARD
// =====================================================

async function loadDashboard() {

    try {

        const [eventsResponse, alertsResponse] = await Promise.all([
            fetch(`${API_URL}/events`),
            fetch(`${API_URL}/alerts`)
        ]);

        if (!eventsResponse.ok) {
            throw new Error("Events API failed");
        }

        if (!alertsResponse.ok) {
            throw new Error("Alerts API failed");
        }

        const events = await eventsResponse.json();
        const alerts = await alertsResponse.json();

        console.log("Events:", events);
        console.log("Alerts:", alerts);


        // ---------------------------------------------
        // TOTAL EVENTS
        // ---------------------------------------------

        document.getElementById("totalEvents").textContent =
            events.length;


        // ---------------------------------------------
        // HIGH SEVERITY
        // ---------------------------------------------

        const highSeverity = events.filter(event =>
            String(event.severity || "").toUpperCase() === "HIGH"
        ).length;

        document.getElementById("highSeverity").textContent =
            highSeverity;


        // ---------------------------------------------
        // FAILED LOGINS
        // ---------------------------------------------

        const failedLogins = events.filter(event =>
            String(event.event_type || "").toUpperCase() === "FAILED_LOGIN"
        ).length;

        document.getElementById("failedLogins").textContent =
            failedLogins;


        // ---------------------------------------------
        // ACTIVE ALERTS
        // ---------------------------------------------

        document.getElementById("activeAlerts").textContent =
            alerts.length;


        // ---------------------------------------------
        // EVENTS TABLE
        // ---------------------------------------------

        renderEvents(events);


        // ---------------------------------------------
        // ALERTS
        // ---------------------------------------------

        renderAlerts(alerts);


        // ---------------------------------------------
        // CHARTS
        // ---------------------------------------------

        renderSourceIPChart(events);

        renderSeverityChart(events);


        document.getElementById("eventsStatus").textContent =
            "Live";

    }

    catch (error) {

        console.error("Dashboard error:", error);

        document.getElementById("eventsStatus").textContent =
            "Connection Error";
    }
}


// =====================================================
// EVENTS TABLE
// =====================================================

function renderEvents(events) {

    const table = document.getElementById("eventsTable");

    if (!events || events.length === 0) {

        table.innerHTML = `
            <tr>
                <td colspan="5" class="empty-state">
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

            let severityClass = "severity-low";

            if (severity === "HIGH") {
                severityClass = "severity-high";
            }
            else if (severity === "MEDIUM") {
                severityClass = "severity-medium";
            }

            return `
                <tr>

                    <td>
                        ${escapeHTML(event.event_type || "-")}
                    </td>

                    <td>
                        ${escapeHTML(event.username || "-")}
                    </td>

                    <td>
                        ${escapeHTML(event.source_ip || "-")}
                    </td>

                    <td>
                        ${escapeHTML(event.message || "-")}
                    </td>

                    <td class="${severityClass}">
                        ${escapeHTML(severity)}
                    </td>

                </tr>
            `;

        })
        .join("");
}


// =====================================================
// ALERTS
// =====================================================

function renderAlerts(alerts) {

    const container =
        document.getElementById("alertsContainer");


    if (!alerts || alerts.length === 0) {

        container.innerHTML = `
            <div class="empty-state">
                No active security alerts
            </div>
        `;

        return;
    }


    container.innerHTML = alerts
        .map(alert => {

            return `
                <div class="alert-card">

                    <h3>
                        🚨 ${escapeHTML(alert.alert || "Security Alert")}
                    </h3>

                    <div class="alert-details">

                        <span>
                            IP:
                            ${escapeHTML(alert.source_ip || "-")}
                        </span>

                        <span>
                            Attempts:
                            ${escapeHTML(
                                String(alert.failed_attempts || 0)
                            )}
                        </span>

                        <span>
                            Severity:
                            ${escapeHTML(alert.severity || "HIGH")}
                        </span>

                    </div>

                </div>
            `;

        })
        .join("");
}


// =====================================================
// SOURCE IP CHART
// =====================================================

function renderSourceIPChart(events) {

    const counts = {};

    events.forEach(event => {

        const ip = event.source_ip || "Unknown";

        counts[ip] = (counts[ip] || 0) + 1;

    });


    const labels = Object.keys(counts);

    const values = Object.values(counts);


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

            labels: labels,

            datasets: [

                {
                    label: "Events",

                    data: values,

                    backgroundColor: "#3b82f6",

                    borderColor: "#60a5fa",

                    borderWidth: 1
                }

            ]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            plugins: {

                legend: {
                    labels: {
                        color: "#9ca3af"
                    }
                }

            },

            scales: {

                x: {
                    ticks: {
                        color: "#9ca3af"
                    },

                    grid: {
                        color: "#1f2937"
                    }
                },

                y: {

                    beginAtZero: true,

                    ticks: {
                        color: "#9ca3af"
                    },

                    grid: {
                        color: "#1f2937"
                    }

                }

            }

        }

    });
}


// =====================================================
// SEVERITY CHART
// =====================================================

function renderSeverityChart(events) {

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

            labels: [
                "High",
                "Medium",
                "Low"
            ],

            datasets: [

                {
                    data: [
                        high,
                        medium,
                        low
                    ],

                    backgroundColor: [
                        "#ef4444",
                        "#f59e0b",
                        "#10b981"
                    ],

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


// =====================================================
// HTML ESCAPE
// =====================================================

function escapeHTML(value) {

    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}


// =====================================================
// REFRESH BUTTON
// =====================================================

document
    .getElementById("refreshBtn")
    .addEventListener("click", loadDashboard);


// =====================================================
// INITIAL LOAD
// =====================================================

loadDashboard();


// =====================================================
// AUTO REFRESH EVERY 10 SECONDS
// =====================================================

setInterval(loadDashboard, 10000);