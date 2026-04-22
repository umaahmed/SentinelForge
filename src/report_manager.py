import os
import time

def generate_report(all_results, timeline_events):
    report_dir = "reports"
    os.makedirs(report_dir, exist_ok=True)
    html_path = os.path.join(report_dir, "forensic_dashboard.html")

    stats = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    types = {} 
    detailed_rows = ""

    for entry in all_results:
        for leak in entry["leaks"]:
            risk = leak["risk"]
            score = leak["score"]
            l_type = leak["type"]
            
            stats[risk] = stats.get(risk, 0) + 1
            types[l_type] = types.get(l_type, 0) + 1
            
            detailed_rows += f"""
            <tr class="log-row">
                <td>
                    <span class="badge {risk.lower()}">{risk}</span><br>
                    <span class="score-text">SCORE: {score}/100</span>
                </td>
                <td class="type-cell">{l_type}</td>
                <td class="payload-cell">{leak['masked']}</td>
                <td>
                    <strong class="file-name">{entry['file']}</strong><br>
                    <small class="hash-text">SHA256: {entry.get('hash', 'N/A')}</small><br>
                </td>
                <td class="rationale">{leak['rationale']}</td>
            </tr>
            """

    timeline_html = ""
    if timeline_events:
        for event in timeline_events:
            color = "#FF003C" if "INJECTED" in event['event'] or "NEW" in event['event'] else "#39FF14" if "NEUTRALIZED" in event['event'] else "#FF8A00"
            timeline_html += f"""
            <div class="timeline-item" style="border-left-color: {color};">
                <span class="timeline-time" style="color: {color};">[{event['time']}] {event['event']}</span><br>
                <strong class="timeline-file">{event['file']}</strong>: <span class="timeline-detail">{event['detail']}</span>
            </div>
            """
    else:
        timeline_html = "<p style='color: #6B7280; font-style: italic;'>No temporal anomalies detected between audit cycles.</p>"

    html_content = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Forensic Intelligence Dashboard</title>
        <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
        <script src="https://cdnjs.cloudflare.com/ajax/libs/html2pdf.js/0.10.1/html2pdf.bundle.min.js"></script>
        <style>
            :root {{
                --bg-main: #06090F;
                --bg-card: #111827;
                --text-main: #E5E7EB;
                --text-muted: #6B7280;
                --neon-blue: #00F0FF;
                --critical: #FF003C;
                --high: #E00035;
                --medium: #FF8A00;
                --low: #3498db;
            }}
            
            body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: var(--bg-main); color: var(--text-main); margin: 0; padding: 20px; }}
            
            /* Top Controls */
            .controls-bar {{ display: flex; justify-content: space-between; align-items: center; max-width: 1300px; margin: 0 auto 20px auto; }}
            .search-box {{ padding: 12px 20px; width: 300px; background: var(--bg-card); border: 1px solid #1F2937; color: var(--neon-blue); border-radius: 6px; font-family: 'Consolas', monospace; outline: none; transition: 0.3s; }}
            .search-box:focus {{ border-color: var(--neon-blue); box-shadow: 0 0 10px rgba(0, 240, 255, 0.2); }}
            .btn-download {{ background: var(--neon-blue); color: #000; border: none; padding: 12px 24px; font-weight: bold; font-family: 'Consolas', monospace; cursor: pointer; border-radius: 6px; box-shadow: 0 0 15px rgba(0, 240, 255, 0.3); transition: 0.3s; }}
            .btn-download:hover {{ background: #00C0CC; box-shadow: 0 0 25px rgba(0, 240, 255, 0.6); transform: translateY(-2px); }}
            
            /* Main Content Container */
            #report-content {{ max-width: 1300px; margin: auto; background: var(--bg-main); }}
            
            /* Header */
            .header {{ text-align: center; padding: 30px; background: linear-gradient(180deg, rgba(17,24,39,1) 0%, rgba(6,9,15,1) 100%); border-bottom: 2px solid var(--neon-blue); border-radius: 10px 10px 0 0; margin-bottom: 30px; position: relative; overflow: hidden; }}
            .header h1 {{ color: var(--neon-blue); font-family: 'Consolas', monospace; letter-spacing: 2px; margin: 0 0 10px 0; font-size: 2.2rem; text-shadow: 0 0 10px rgba(0,240,255,0.3); }}
            .header p {{ color: var(--text-muted); font-size: 1rem; margin: 0; }}
            
            /* Grid Layouts */
            .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 25px; margin-bottom: 30px; }}
            
            /* Cards */
            .card {{ background: var(--bg-card); padding: 25px; border-radius: 10px; border: 1px solid #1F2937; box-shadow: 0 4px 6px rgba(0,0,0,0.3); transition: transform 0.2s; }}
            .card:hover {{ border-color: #374151; }}
            .card h2 {{ color: #FFF; font-size: 1.2rem; margin-top: 0; border-bottom: 1px solid #374151; padding-bottom: 15px; margin-bottom: 20px; font-family: 'Consolas', monospace; display: flex; align-items: center; justify-content: space-between; }}
            
            /* Table Styling */
            .table-container {{ overflow-x: auto; }}
            table {{ width: 100%; border-collapse: separate; border-spacing: 0; background: var(--bg-card); border-radius: 8px; overflow: hidden; }}
            th, td {{ padding: 15px; text-align: left; border-bottom: 1px solid #1F2937; font-size: 0.95rem; }}
            th {{ background: #1F2937; color: var(--neon-blue); font-family: 'Consolas', monospace; text-transform: uppercase; letter-spacing: 1px; }}
            tr:hover td {{ background: rgba(255,255,255,0.02); }}
            tr:last-child td {{ border-bottom: none; }}
            
            /* Badges & Typography */
            .badge {{ padding: 6px 10px; border-radius: 4px; font-weight: bold; font-size: 0.8rem; letter-spacing: 0.5px; display: inline-block; }}
            .critical {{ background: rgba(255, 0, 60, 0.15); color: var(--critical); border: 1px solid var(--critical); box-shadow: 0 0 10px rgba(255,0,60,0.2); }}
            .high {{ background: rgba(224, 0, 53, 0.15); color: var(--high); border: 1px solid var(--high); }}
            .medium {{ background: rgba(255, 138, 0, 0.15); color: var(--medium); border: 1px solid var(--medium); }}
            .low {{ background: rgba(52, 152, 219, 0.15); color: var(--low); border: 1px solid var(--low); }}
            
            .score-text {{ font-size: 0.75rem; color: var(--text-muted); margin-top: 6px; display: inline-block; font-family: 'Consolas', monospace; }}
            .payload-cell {{ font-family: 'Consolas', monospace; color: #D1D5DB; letter-spacing: 1px; }}
            .file-name {{ color: #FFF; font-size: 1.05rem; }}
            .hash-text {{ color: var(--text-muted); font-family: 'Consolas', monospace; font-size: 0.8rem; }}
            .rationale {{ font-style: italic; color: #9CA3AF; line-height: 1.5; }}
            
            /* Timeline */
            .timeline-container {{ background: #06090F; padding: 20px; border-radius: 8px; border: 1px solid #1F2937; max-height: 300px; overflow-y: auto; }}
            .timeline-item {{ border-left-width: 3px; border-left-style: solid; padding-left: 20px; margin-bottom: 20px; position: relative; }}
            .timeline-item::before {{ content: ''; position: absolute; left: -7px; top: 0; width: 11px; height: 11px; border-radius: 50%; background: inherit; }}
            .timeline-time {{ font-weight: bold; font-family: 'Consolas', monospace; font-size: 0.9rem; }}
            .timeline-file {{ color: var(--text-main); font-size: 1.05rem; }}
            .timeline-detail {{ color: #9CA3AF; }}
            
            /* Print Specific */
            @media print {{
                body {{ background: #FFF; color: #000; }}
                .controls-bar {{ display: none; }}
                #report-content {{ max-width: 100%; }}
                .html2pdf__page-break {{ page-break-before: always; }}
            }}
        </style>
    </head>
    <body>
        
        <div class="controls-bar" data-html2canvas-ignore="true">
            <input type="text" id="searchInput" class="search-box" placeholder="🔍 Filter logs by typing..." onkeyup="filterTable()">
            <button onclick="generatePDF()" class="btn-download" id="pdfBtn">💾 GENERATE PDF REPORT</button>
        </div>

        <div id="report-content">
            <div class="header">
                <h1>FORENSIC AUDIT INTELLIGENCE</h1>
                <p>SCAN TIMESTAMP: {time.ctime()} | QUANTITATIVE SCORING ENGINE: ACTIVE</p>
            </div>

            <div class="grid-2">
                <div class="card">
                    <h2>THREAT DISTRIBUTION</h2>
                    <div style="position: relative; height:250px; width:100%">
                        <canvas id="riskChart"></canvas>
                    </div>
                </div>
                <div class="card">
                    <h2>DATA CATEGORY METRICS</h2>
                    <div style="position: relative; height:250px; width:100%">
                        <canvas id="typeChart"></canvas>
                    </div>
                </div>
            </div>

            <div class="card" style="margin-bottom: 30px;">
                <h2>DIFFERENTIAL TIMELINE (STATE TRACKING)</h2>
                <div class="timeline-container">
                    {timeline_html}
                </div>
            </div>

            <div class="card" id="log-section">
                <h2>INCIDENT LOG</h2>
                <div class="table-container">
                    <table id="forensicTable">
                        <thead>
                            <tr>
                                <th>SEVERITY</th>
                                <th>DATA CLASSIFICATION</th>
                                <th>REDACTED PAYLOAD</th>
                                <th>SOURCE METADATA</th>
                                <th>ENGINE RATIONALE</th>
                            </tr>
                        </thead>
                        <tbody>
                            {detailed_rows}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <script>
            // Live Search Filtering Logic
            function filterTable() {{
                const input = document.getElementById("searchInput");
                const filter = input.value.toUpperCase();
                const table = document.getElementById("forensicTable");
                const tr = table.getElementsByTagName("tr");

                for (let i = 1; i < tr.length; i++) {{
                    let textValue = tr[i].textContent || tr[i].innerText;
                    if (textValue.toUpperCase().indexOf(filter) > -1) {{
                        tr[i].style.display = "";
                    }} else {{
                        tr[i].style.display = "none";
                    }}
                }}
            }}

            // Event Listener: Snap to table on Enter key press
            document.getElementById("searchInput").addEventListener("keypress", function(event) {{
                if (event.key === "Enter") {{
                    event.preventDefault();
                    document.getElementById("log-section").scrollIntoView({{ behavior: "smooth", block: "start" }});
                }}
            }});

            // Chart Rendering
            Chart.defaults.color = '#9CA3AF';
            Chart.defaults.font.family = "'Segoe UI', sans-serif";

            new Chart(document.getElementById('riskChart'), {{
                type: 'doughnut',
                data: {{
                    labels: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'],
                    datasets: [{{
                        data: [{stats.get('CRITICAL', 0)}, {stats.get('HIGH', 0)}, {stats.get('MEDIUM', 0)}, {stats.get('LOW', 0)}],
                        backgroundColor: ['#FF003C', '#E00035', '#FF8A00', '#3498db'],
                        borderWidth: 2,
                        borderColor: '#111827',
                        hoverOffset: 10
                    }}]
                }},
                options: {{ 
                    responsive: true, maintainAspectRatio: false,
                    plugins: {{ legend: {{ position: 'right', labels: {{ padding: 20, font: {{ size: 12, family: 'Consolas' }} }} }} }},
                    cutout: '70%'
                }}
            }});

            new Chart(document.getElementById('typeChart'), {{
                type: 'bar',
                data: {{
                    labels: {list(types.keys())},
                    datasets: [{{
                        label: 'Detected Anomalies',
                        data: {list(types.values())},
                        backgroundColor: 'rgba(0, 240, 255, 0.8)',
                        borderColor: '#00F0FF',
                        borderWidth: 1,
                        borderRadius: 4
                    }}]
                }},
                options: {{ 
                    responsive: true, maintainAspectRatio: false,
                    scales: {{ 
                        y: {{ beginAtZero: true, ticks: {{ stepSize: 1 }}, grid: {{ color: 'rgba(255, 255, 255, 0.05)' }} }}, 
                        x: {{ grid: {{ display: false }}, ticks: {{ font: {{ family: 'Consolas' }} }} }} 
                    }},
                    plugins: {{ legend: {{ display: false }} }}
                }}
            }});

            // High Fidelity PDF Generation
            function generatePDF() {{
                const element = document.getElementById('report-content');
                const btn = document.getElementById('pdfBtn');
                const originalText = btn.innerHTML;
                
                btn.innerHTML = '⏳ EXECUTING DOM CAPTURE...';
                btn.style.background = '#FF8A00';
                
                // Ensure all table rows are visible before printing
                const tr = document.getElementsByTagName("tr");
                for (let i = 1; i < tr.length; i++) {{ tr[i].style.display = ""; }}
                document.getElementById("searchInput").value = "";
                
                const opt = {{
                    margin:       [0.5, 0.5, 0.5, 0.5],
                    filename:     'SOC_Audit_Report_{int(time.time())}.pdf',
                    image:        {{ type: 'jpeg', quality: 1.0 }},
                    html2canvas:  {{ scale: 2, backgroundColor: '#06090F', useCORS: true }},
                    jsPDF:        {{ unit: 'in', format: 'a4', orientation: 'landscape' }}
                }};

                html2pdf().set(opt).from(element).save().then(() => {{
                    btn.innerHTML = originalText;
                    btn.style.background = '#00F0FF';
                }});
            }}
        </script>
    </body>
    </html>
    """

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)