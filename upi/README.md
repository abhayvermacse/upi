#live demo :- https://bhai-bhaui.vercel.app/
# UPI Shield


Offline keyword scanner for suspicious UPI messages and payment links.

## Use it

- Open the public/index.html file in a browser for the standalone interface.
- Or run the local Streamlit interface:

  pip install -r requirements.txt
  python -m streamlit run app.py

The scanner runs locally and uses keyword matches for its score.

## Deploy

Vercel serves the public/index.html file as a static site. No serverless service is required.
