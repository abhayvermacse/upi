# UPI Shield

Offline keyword scanner for suspicious UPI messages and payment links.

Live demo: https://bhai-bhaui.vercel.app/
> Note (2026-12-06): this demo link could not be verified from here — a fetch
> returned HTTP 402. If it does not open for you, run the app locally (below)
> or check the Vercel deployment status.

## Use it

- Open `public/index.html` in a browser for the standalone interface.
  It has four tabs: Scam Scanner, UPI Link & VPA Inspector, PIN Simulator
  (teaches that a UPI PIN is never needed to *receive* money), and the
  1930 Cyber Cell emergency centre with bank fraud helplines.
- Or run the local Streamlit interface:

  ```sh
  pip install -r requirements.txt
  python -m streamlit run app.py
  ```

The scanner runs locally and uses keyword matches for its score — 115 scam
indicators across 5 categories (urgency, fake authority, threat, greed,
credentials trap). No API key is needed: nothing is sent anywhere. The only
network fetch the static page makes is Google Fonts (with system-font
fallbacks, so it still works offline).

## Deploy

Vercel serves `public/index.html` as a static site (`vercel.json` rewrites
`/` to it). No serverless service is required.

## Tests

```sh
python tests/test_shield.py
```

This runs the offline checks with no extra dependencies (Streamlit is stubbed
for the `app.py` import test). The checks cover high/low-risk scoring, risk
boundaries, word-boundary matching, HTML escaping of highlighted output,
dominant-scam-type selection, deterministic keyword order, JS/Python rule
parity, and UPI-intent parsing.

## What was fixed (2026-12-06 audit)

See `CHANGES.md` in the fix set for the full list. Headline items:

- **XSS in the web highlighter**: pasted HTML (e.g. `<img onerror=...>`)
  was injected via `innerHTML` and could execute; keywords could also match
  inside the `<mark>` tags a previous pass had inserted. Rewritten as a
  single pass over HTML-escaped text with word boundaries.
- **UPI inspector crashed on `%`**: `decodeURIComponent()` on top of
  `URLSearchParams` double-decoded, so a payee name like "100% Genuine"
  threw and blanked every field. Removed; garbage input and invalid VPAs
  are now rejected with a message instead of showing "Low Direct Risk".
- **JS/Python rule drift**: the web UI had 112 keywords, Python had 89.
  Both now have the same 115, with the same per-category score cap.
- **Markdown injection in `app.py`**: payee-controlled values were shown
  with `st.write()` (renders Markdown); now `st.text()` (plain text).
- **False "150+" claim**: the page claimed 150+ patterns; the real count
  is 115. Copy corrected.
