const API_URL = "http://127.0.0.1:8000";


// =====================================================
// LOAD DASHBOARD DATA
// =====================================================

async function loadDashboard() {

    try {

        const [eventsResponse, alertsResponse] = await Promise.all([
            fetch(`${API_URL}/events`),
            fetch(`${API_URL}/alerts`)
        ]);


        // Check events response

        if (!eventsResponse.ok) {
            throw new Error(
                `Events API failed: ${eventsResponse.status}`
            );
        }


        // Check alerts response

        if (!alertsResponse.ok) {
            throw new Error(
                `Alerts API failed: ${alertsResponse.status}`
            );
        }


        const eventsData = await eventsResponse.json();
        const alertsData = await alertsResponse.json();


        console.log("Events API response:", eventsData);
        console.log("Alerts API response:", alertsData);


        // =================================================
        // IMPORTANT
        // Handle both:
        //
        // [ {...}, {...} ]
        //
        // AND
        //
        // { total_events: 4, events: [...] }
        // =================================================

        const events = normalizeEvents(eventsData);
        const alerts = normalizeAlerts(alertsData);


        console.log("Normalized events:", events);
        console.log("Normalized alerts:", alerts);


        // Update everything

        updateStats(events, alerts);

        displayEvents(events);

        displayAlerts(alerts);

        displayAllEvents(events);

        displayAllAlerts(alerts);

        displayNetworkActivity(events);

    }

    catch (error) {

        console.error("Dashboard error:", error);


        // Dashboard events

        const eventsTable =
            document.getElementById("eventsTable");

        if (eventsTable) {

            eventsTable.innerHTML =
                `<tr>
                    <td colspan="5">
                        Unable to load security events
                    </td>
                </tr>`;
        }


        // Dashboard alerts

        const alertsList =
            document.getElementById("alertsList");

        if (alertsList) {

            alertsList.innerHTML =
                `<p>Unable to load alerts</p>`;
        }


        // All events

        const allEventsTable =
            document.getElementById("allEventsTable");

        if (allEventsTable) {

            allEventsTable.innerHTML =
                `<tr>
                    <td colspan="6">
                        Unable to load security events
                    </td>
                </tr>`;
        }


        // All alerts

        const allAlertsList =
            document.getElementById("allAlertsList");

        if (allAlertsList) {

            allAlertsList.innerHTML =
                `<p>Unable to load alerts</p>`;
        }

    }

}



// =====================================================
// NORMALIZE EVENTS
// =====================================================

function normalizeEvents(data) {

    if (Array.isArray(data)) {
        return data;
    }


    if (data && Array.isArray(data.events)) {
        return data.events;
    }


    if (data && Array.isArray(data.data)) {
        return data.data;
    }


    return [];

}



// =====================================================
// NORMALIZE ALERTS
// =====================================================

function normalizeAlerts(data) {

    if (Array.isArray(data)) {
        return data;
    }


    if (data && Array.isArray(data.alerts)) {
        return data.alerts;
    }


    if (data && Array.isArray(data.data)) {
        return data.data;
    }


    return [];

}



// =====================================================
// UPDATE DASHBOARD STATISTICS
// =====================================================

function updateStats(events, alerts) {


    const totalEvents =
        events.length;


    const highSeverity =
        events.filter(event =>
            String(event.severity || "").toUpperCase() === "HIGH"
        ).length;


    const failedLogins =
        events.filter(event => {

            const type =
                String(event.event_type || "").toUpperCase();

            return (
                type === "FAILED_LOGIN" ||
                type === "SSH_LOGIN_FAILED"
            );

        }).length;


    const activeAlerts =
        alerts.length;


    // Update HTML

    document.getElementById("totalEvents").textContent =
        totalEvents;

    document.getElementById("highSeverity").textContent =
        highSeverity;

    document.getElementById("failedLogins").textContent =
        failedLogins;

    document.getElementById("activeAlerts").textContent =
        activeAlerts;

}



// =====================================================
// DISPLAY RECENT EVENTS
// =====================================================

function displayEvents(events) {


    const table =
        document.getElementById("eventsTable");


    if (!table) {
        return;
    }


    if (events.length === 0) {

        table.innerHTML =
            `<tr>
                <td colspan="5">
                    No security events found
                </td>
            </tr>`;

        return;
    }


    table.innerHTML = "";


    // Show newest first

    events
        .slice()
        .reverse()
        .forEach(event => {


            const row =
                document.createElement("tr");


            const severity =
                String(event.severity || "").toLowerCase();


            row.innerHTML = `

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

                <td>

                    <span class="severity ${severity}">

                        ${escapeHTML(event.severity || "-")}

                    </span>

                </td>

            `;


            table.appendChild(row);

        });

}



// =====================================================
// DISPLAY ALL EVENTS
// =====================================================

function displayAllEvents(events) {


    const table =
        document.getElementById("allEventsTable");


    if (!table) {
        return;
    }


    if (events.length === 0) {

        table.innerHTML =
            `<tr>
                <td colspan="6">
                    No security events found
                </td>
            </tr>`;

        return;
    }


    table.innerHTML = "";


    events
        .slice()
        .reverse()
        .forEach(event => {


            const row =
                document.createElement("tr");


            const severity =
                String(event.severity || "").toLowerCase();


            row.innerHTML = `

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

                <td>

                    <span class="severity ${severity}">
                        ${escapeHTML(event.severity || "-")}
                    </span>

                </td>

                <td>
                    ${formatTimestamp(event.timestamp)}
                </td>

            `;


            table.appendChild(row);

        });

}



// =====================================================
// DISPLAY DASHBOARD ALERTS
// =====================================================

function displayAlerts(alerts) {


    const container =
        document.getElementById("alertsList");


    if (!container) {
        return;
    }


    if (alerts.length === 0) {

        container.innerHTML =
            `<p class="no-alerts">
                No active security alerts
            </p>`;

        return;
    }


    container.innerHTML = "";


    alerts.forEach(alert => {


        const alertBox =
            document.createElement("div");


        alertBox.className =
            "alert-item";


        alertBox.innerHTML = `

            <strong>
                🚨 ${escapeHTML(
                    alert.alert ||
                    alert.message ||
                    "Security Alert"
                )}
            </strong>

            <p>
                Source IP:
                <b>
                    ${escapeHTML(alert.source_ip || "-")}
                </b>
            </p>

            <p>
                Failed attempts:
                <b>
                    ${escapeHTML(
                        String(alert.failed_attempts ?? "-")
                    )}
                </b>
            </p>

            <span class="severity high">

                ${escapeHTML(
                    alert.severity || "HIGH"
                )}

            </span>

        `;


        container.appendChild(alertBox);

    });

}



// =====================================================
// DISPLAY ALL ALERTS
// =====================================================

function displayAllAlerts(alerts) {


    const container =
        document.getElementById("allAlertsList");


    if (!container) {
        return;
    }


    if (alerts.length === 0) {

        container.innerHTML =
            `<p class="no-alerts">
                No active security alerts
            </p>`;

        return;
    }


    container.innerHTML = "";


    alerts.forEach(alert => {


        const alertBox =
            document.createElement("div");


        alertBox.className =
            "alert-item";


        alertBox.innerHTML = `

            <strong>
                🚨 ${escapeHTML(
                    alert.alert ||
                    alert.message ||
                    "Security Alert"
                )}
            </strong>

            <p>
                Source IP:
                <b>
                    ${escapeHTML(alert.source_ip || "-")}
                </b>
            </p>

            <p>
                Failed attempts:
                <b>
                    ${escapeHTML(
                        String(alert.failed_attempts ?? "-")
                    )}
                </b>
            </p>

            <p>
                Severity:
                <b>
                    ${escapeHTML(alert.severity || "HIGH")}
                </b>
            </p>

        `;


        container.appendChild(alertBox);

    });

}



// =====================================================
// NETWORK ACTIVITY
// =====================================================

function displayNetworkActivity(events) {


    const container =
        document.getElementById("networkList");


    if (!container) {
        return;
    }


    if (events.length === 0) {

        container.innerHTML =
            `<p>No network activity found.</p>`;

        return;
    }


    // Count events per IP

    const ipMap = {};


    events.forEach(event => {

        const ip =
            event.source_ip || "Unknown";


        if (!ipMap[ip]) {

            ipMap[ip] = {
                count: 0,
                high: 0
            };

        }


        ipMap[ip].count++;


        if (
            String(event.severity || "").toUpperCase()
            === "HIGH"
        ) {

            ipMap[ip].high++;

        }

    });


    container.innerHTML = "";


    Object.entries(ipMap).forEach(
        ([ip, data]) => {


            const card =
                document.createElement("div");


            card.className =
                "network-card";


            card.innerHTML = `

                <h3>
                    🌐 ${escapeHTML(ip)}
                </h3>

                <p>
                    Total Events:
                    <b>${data.count}</b>
                </p>

                <p>
                    High Severity:
                    <b>${data.high}</b>
                </p>

            `;


            container.appendChild(card);

        }
    );

}



// =====================================================
// NAVIGATION
// =====================================================

function showPage(pageName) {


    // Hide all pages

    document.querySelectorAll(".page")
        .forEach(page => {

            page.classList.remove("active");

        });


    // Remove active from navigation

    document.querySelectorAll(".nav-item")
        .forEach(item => {

            item.classList.remove("active");

        });


    // Show selected page

    const selectedPage =
        document.getElementById(
            pageName + "Page"
        );


    if (selectedPage) {

        selectedPage.classList.add("active");

    }


    // Active sidebar item

    const selectedNav =
        document.querySelector(
            `.nav-item[data-page="${pageName}"]`
        );


    if (selectedNav) {

        selectedNav.classList.add("active");

    }


    // Update heading

    const title =
        document.getElementById("pageTitle");

    const description =
        document.getElementById("pageDescription");


    if (pageName === "dashboard") {

        title.textContent =
            "Security Dashboard";

        description.textContent =
            "Real-time security monitoring";

    }

    else if (pageName === "alerts") {

        title.textContent =
            "Security Alerts";

        description.textContent =
            "Monitor detected security threats";

    }

    else if (pageName === "events") {

        title.textContent =
            "Security Events";

        description.textContent =
            "View all recorded security events";

    }

    else if (pageName === "network") {

        title.textContent =
            "Network Activity";

        description.textContent =
            "Monitor network source activity";

    }

}



// =====================================================
// SIDEBAR BUTTON EVENTS
// =====================================================

document.querySelectorAll(".nav-item")
    .forEach(item => {


        item.addEventListener("click", function() {


            const page =
                this.getAttribute("data-page");


            showPage(page);

        });

    });



// =====================================================
// HTML SECURITY FUNCTION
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
// TIMESTAMP FORMATTER
// =====================================================

function formatTimestamp(timestamp) {


    if (!timestamp) {
        return "-";
    }


    try {

        return new Date(timestamp)
            .toLocaleString();

    }

    catch {

        return timestamp;

    }

}



// =====================================================
// INITIAL LOAD
// =====================================================

loadDashboard();



// =====================================================
// AUTO REFRESH EVERY 5 SECONDS
// =====================================================

setInterval(loadDashboard, 5000);