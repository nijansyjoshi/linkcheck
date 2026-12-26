# LinkCheck — Advanced Web Development frontend

React 18 + Vite responsive website for the **URL Link Analysis Platform** project.

## Run on your laptop

1. Install Node.js (version 18 or newer).
2. Open this folder in VS Code and open **Terminal → New Terminal**.
3. Run:

```bash
npm install
npm run dev
```

4. Open the localhost link shown in the terminal (normally http://localhost:5173).

## What works now

- Responsive sidebar and navigation (URL Scanner, Scan History, About)
- URL input and validation
- URL structure check (HTTPS, unusual URL structure, domain)
- Clear explanation for every check
- Recent 20 scans saved in the browser using localStorage
- Error, loading and empty states
- Ready for a Node.js + Express backend

**Important:** The default version is PREVIEW ONLY. It does **not** verify website safety, detect phishing or malware, or generate a trust score. A URL can look normal and still be dangerous. The frontend must never claim a live security verdict without an actual backend scanner.

## Connect your Express backend

Create a `.env` file in the project root:

```env
VITE_API_BASE_URL=http://localhost:5000
```

Restart `npm run dev`. The frontend will POST to `http://localhost:5000/api/scan` with:

```json
{"url":"https://example.com/"}
```

Your backend must respond with something like:

```json
{
  "score": 82,
  "summary": "The connected security service reported no major threats, but no scan is conclusive.",
  "checks": [
    {"name":"HTTPS connection","state":"pass","detail":"The website uses HTTPS."},
    {"name":"Domain reputation","state":"pass","detail":"No alerts returned by the threat-intelligence provider."},
    {"name":"Phishing lookup","state":"unknown","detail":"Provider check unavailable."}
  ],
  "warnings": []
}
```

`state` must be `pass`, `warn`, `fail`, or `unknown`. The frontend derives a presentation category from `score` (75–100 lower risk, 45–74 caution, 0–44 higher risk). Your **backend** must calculate the score from actual evidence and document its logic. Never substitute a random score.

**Backend notes:** Enable CORS for your frontend's origin, validate URLs server-side, prevent server-side request forgery (SSRF) by blocking loopback/private/internal networks, protect any API keys, apply rate limiting and timeouts, and store results in MongoDB if required. Threat-intelligence providers often have usage terms. The frontend by itself does not contact submitted URLs.

## AWD concepts used

- React functional components, `useState`, `useEffect`, `useMemo`
- Controlled forms and event handling
- Conditional rendering and `.map()` lists
- `fetch` and async/await for REST APIs
- React component state, localStorage persistence
- CSS responsive layout and accessibility labels

## Next extensions

Authentication, server-side scan history, charts, reports, download as PDF, and real API-based phishing detection.
