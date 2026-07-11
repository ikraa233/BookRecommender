from flask import Flask, request, jsonify, g
from flask_cors import CORS
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
import requests
import psycopg2
import psycopg2.extras
import os
import re
import jwt
import datetime
from datetime import timezone
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
CORS(app)  # allows your HTML file (different origin) to call this API

# =========================================================
# 0. User accounts (PostgreSQL + JWT tokens)
# =========================================================
# NOTE: in a real production app this secret should come from an
# environment variable, not be hardcoded. It's fine for a school project
# running on your own machine, just don't reuse this key if you deploy it.
JWT_SECRET = "change-this-secret-key-please"
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_DAYS = 7

# Connection settings for your local PostgreSQL server. Override any of
# these with environment variables if your setup differs, e.g.:
#   set PGPASSWORD=your_password   (Windows)
#   export PGPASSWORD=your_password (macOS/Linux)
DB_CONFIG = {
    "host": os.environ.get("PGHOST", "localhost"),
    "port": os.environ.get("PGPORT", "5432"),
    "dbname": os.environ.get("PGDATABASE", "book_recommendation_db"),
    "user": os.environ.get("PGUSER", "postgres"),
    "password": os.environ.get("PGPASSWORD", "ikraam"),
}

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
VALID_SHELF_STATUSES = ("Want", "Reading", "Done", "Skip")


def get_db():
    """Open a new PostgreSQL connection. Rows come back as dict-like objects."""
    return psycopg2.connect(**DB_CONFIG)


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS shelf_items (
            id SERIAL PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            book_title TEXT NOT NULL,
            book_author TEXT NOT NULL,
            book_cover TEXT,
            book_description TEXT,
            status TEXT NOT NULL CHECK (status IN ('Want', 'Reading', 'Done', 'Skip')),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (user_id, book_title, book_author)
        )
    """)
    conn.commit()
    cur.close()
    conn.close()


init_db()


def make_token(user_id):
    payload = {
        "user_id": user_id,
        "exp": datetime.datetime.now(timezone.utc) + datetime.timedelta(days=JWT_EXPIRY_DAYS),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def user_to_dict(row):
    return {"id": row["id"], "name": row["name"], "email": row["email"]}


def login_required(f):
    """Decorator for routes that require a valid Authorization: Bearer <token> header."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header."}), 401

        token = auth_header.split(" ", 1)[1]
        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Session expired. Please log in again."}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid session token."}), 401

        conn = get_db()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("SELECT * FROM users WHERE id = %s", (payload["user_id"],))
        row = cur.fetchone()
        cur.close()
        conn.close()
        if not row:
            return jsonify({"error": "User no longer exists."}), 401

        g.current_user = row
        return f(*args, **kwargs)
    return wrapper


@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not name or not email or not password:
        return jsonify({"error": "Name, email, and password are all required."}), 400
    if not EMAIL_RE.match(email):
        return jsonify({"error": "Please enter a valid email address."}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE email = %s", (email,))
    if cur.fetchone():
        cur.close()
        conn.close()
        return jsonify({"error": "An account with that email already exists."}), 409

    password_hash = generate_password_hash(password)
    try:
        cur.execute(
            "INSERT INTO users (name, email, password_hash) VALUES (%s, %s, %s) RETURNING id",
            (name, email, password_hash),
        )
        user_id = cur.fetchone()[0]
        conn.commit()
    except psycopg2.errors.UniqueViolation:
        # Handles the rare race where two requests register the same email
        # at almost the same moment.
        conn.rollback()
        return jsonify({"error": "An account with that email already exists."}), 409
    finally:
        cur.close()
        conn.close()

    token = make_token(user_id)
    return jsonify({"token": token, "user": {"id": user_id, "name": name, "email": email}})


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(force=True)
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    conn = get_db()
    cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    cur.execute("SELECT * FROM users WHERE email = %s", (email,))
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row or not check_password_hash(row["password_hash"], password):
        return jsonify({"error": "Incorrect email or password."}), 401

    token = make_token(row["id"])
    return jsonify({"token": token, "user": user_to_dict(row)})


@app.route("/api/me", methods=["GET"])
@login_required
def me():
    return jsonify({"user": user_to_dict(g.current_user)})


# =========================================================
# 0b. Shelf: each user's Want / Reading / Done / Skip books
# =========================================================
@app.route("/api/shelf", methods=["POST"])
@login_required
def save_to_shelf():
    """Add or update a book on the current user's shelf.
    Clicking a different status button (e.g. Want -> Done) for the same
    book just updates its status rather than creating a duplicate row,
    thanks to the UNIQUE(user_id, book_title, book_author) constraint.
    """
    data = request.get_json(force=True)
    title = (data.get("title") or "").strip()
    author = (data.get("author") or "").strip()
    cover = data.get("cover") or ""
    description = data.get("description") or ""
    status = (data.get("status") or "").strip()

    if not title or not author:
        return jsonify({"error": "Book title and author are required."}), 400
    if status not in VALID_SHELF_STATUSES:
        return jsonify({"error": f"Status must be one of {VALID_SHELF_STATUSES}."}), 400

    conn = get_db()
    cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    cur.execute("""
        INSERT INTO shelf_items (user_id, book_title, book_author, book_cover, book_description, status)
        VALUES (%s, %s, %s, %s, %s, %s)
        ON CONFLICT (user_id, book_title, book_author)
        DO UPDATE SET status = EXCLUDED.status,
                      book_cover = EXCLUDED.book_cover,
                      book_description = EXCLUDED.book_description,
                      updated_at = now()
        RETURNING id, book_title AS title, book_author AS author,
                  book_cover AS cover, book_description AS description, status
    """, (g.current_user["id"], title, author, cover, description, status))
    row = cur.fetchone()
    conn.commit()
    cur.close()
    conn.close()

    return jsonify(row)


@app.route("/api/shelf", methods=["GET"])
@login_required
def get_shelf():
    """Return every book on the current user's shelf, newest update first.
    Optionally filter with ?status=Want (or Reading / Done / Skip).
    """
    status_filter = request.args.get("status")

    conn = get_db()
    cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    if status_filter:
        cur.execute("""
            SELECT id, book_title AS title, book_author AS author, book_cover AS cover,
                   book_description AS description, status, updated_at
            FROM shelf_items
            WHERE user_id = %s AND status = %s
            ORDER BY updated_at DESC
        """, (g.current_user["id"], status_filter))
    else:
        cur.execute("""
            SELECT id, book_title AS title, book_author AS author, book_cover AS cover,
                   book_description AS description, status, updated_at
            FROM shelf_items
            WHERE user_id = %s
            ORDER BY updated_at DESC
        """, (g.current_user["id"],))
    rows = cur.fetchall()
    cur.close()
    conn.close()

    return jsonify(rows)


@app.route("/api/shelf/<int:item_id>", methods=["DELETE"])
@login_required
def delete_shelf_item(item_id):
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "DELETE FROM shelf_items WHERE id = %s AND user_id = %s",
        (item_id, g.current_user["id"]),
    )
    deleted = cur.rowcount
    conn.commit()
    cur.close()
    conn.close()

    if deleted == 0:
        return jsonify({"error": "Shelf item not found."}), 404
    return jsonify({"status": "deleted"})


# =========================================================
# 1. Load the Kaggle dataset once at startup (primary source)
# =========================================================
print("Loading dataset...")

books = pd.read_csv("data/Books.csv", low_memory=False)

books = books[[
    "ISBN", "Book-Title", "Book-Author",
    "Year-Of-Publication", "Publisher", "Image-URL-M"
]].dropna(subset=["Book-Title", "Book-Author"])

books = books.drop_duplicates(subset="Book-Title").reset_index(drop=True)

books["combined"] = books["Book-Title"].astype(str) + " " + books["Book-Author"].astype(str)

print(f"Loaded {len(books)} books from dataset.")

vectorizer = TfidfVectorizer(stop_words="english")
tfidf_matrix = vectorizer.fit_transform(books["combined"])

print("TF-IDF index built. Server ready.")

# How similar the best dataset match has to be before we trust it.
# If nothing clears this bar, we treat it as "not found" and fall back
# to Open Library instead of returning junk matches.
DATASET_MATCH_THRESHOLD = 0.15


# =========================================================
# 2. Dataset-based recommendation (tried first)
# =========================================================
def recommend_from_dataset(query, top_n=6):
    query_vec = vectorizer.transform([query])
    scores = cosine_similarity(query_vec, tfidf_matrix).flatten()
    top_indices = scores.argsort()[-top_n:][::-1]

    if len(top_indices) == 0 or scores[top_indices[0]] < DATASET_MATCH_THRESHOLD:
        return None  # signal: not found in dataset, fall back to Open Library

    results = books.iloc[top_indices][[
        "Book-Title", "Book-Author", "Year-Of-Publication",
        "Publisher", "Image-URL-M"
    ]].copy()

    results.rename(columns={
        "Book-Title": "title",
        "Book-Author": "author",
        "Year-Of-Publication": "year",
        "Publisher": "publisher",
        "Image-URL-M": "cover"
    }, inplace=True)

    records = results.to_dict(orient="records")
    for r in records:
        r["description"] = "No description available."
        r["reason"] = f'Matched from our local dataset based on similarity to "{query}".'
        r["source"] = "dataset"
    return records


# =========================================================
# 3. Open Library fallback (used when the dataset has nothing good)
# =========================================================
OPEN_LIBRARY_SEARCH = "https://openlibrary.org/search.json"
OPEN_LIBRARY_WORK = "https://openlibrary.org{key}.json"
OPEN_LIBRARY_COVER = "https://covers.openlibrary.org/b/id/{cover_id}-M.jpg"


def open_library_search(query, limit=10):
    """Run a single Open Library search query and return raw doc items."""
    params = {
        "q": query,
        "limit": limit,
        "fields": "key,title,author_name,first_publish_year,cover_i,subject",
    }
    resp = requests.get(OPEN_LIBRARY_SEARCH, params=params, timeout=8)
    resp.raise_for_status()
    return resp.json().get("docs", [])


def get_work_description(key):
    """Fetch the longer description for a single work."""
    if not key:
        return "No description available."
    try:
        resp = requests.get(OPEN_LIBRARY_WORK.format(key=key), timeout=8)
        resp.raise_for_status()
        desc = resp.json().get("description", "")
        if isinstance(desc, dict):
            desc = desc.get("value", "")
        return desc or "No description available."
    except requests.RequestException:
        return "No description available."


def parse_doc(doc, with_description=False):
    """Turn a raw Open Library doc into the shape our frontend expects."""
    cover_id = doc.get("cover_i")
    cover = OPEN_LIBRARY_COVER.format(cover_id=cover_id) if cover_id else ""

    book = {
        "title": doc.get("title", "Unknown title"),
        "author": ", ".join(doc.get("author_name", ["Unknown author"])),
        "year": str(doc.get("first_publish_year", "")),
        "subjects": doc.get("subject", [])[:5],
        "cover": cover,
        "description": "No description available.",
        "source": "open_library",
        "_key": doc.get("key", ""),
    }
    if with_description:
        book["description"] = get_work_description(book["_key"])
    return book


def find_seed_book(query):
    docs = open_library_search(f'title:"{query}"', limit=5)
    if not docs:
        docs = open_library_search(query, limit=5)
    if not docs:
        return None
    return parse_doc(docs[0], with_description=True)


def find_similar_books_online(seed, top_n=6):
    results = []
    seen_titles = {seed["title"].lower()}

    first_author = seed["author"].split(",")[0].strip()
    shared_subject = seed["subjects"][0] if seed["subjects"] else None

    if first_author and first_author != "Unknown author":
        for doc in open_library_search(f'author:"{first_author}"', limit=10):
            b = parse_doc(doc)
            if b["title"].lower() not in seen_titles:
                results.append(b)
                seen_titles.add(b["title"].lower())

    if shared_subject:
        for doc in open_library_search(f'subject:"{shared_subject}"', limit=10):
            b = parse_doc(doc)
            if b["title"].lower() not in seen_titles:
                results.append(b)
                seen_titles.add(b["title"].lower())

    results = results[:top_n]

    for b in results:
        b["description"] = get_work_description(b["_key"])

    return results, shared_subject, first_author


def build_reason_online(book, seed, shared_subject, first_author):
    book_first_author = book["author"].split(",")[0].strip()
    if book_first_author == first_author and first_author != "Unknown author":
        return f'Written by {book["author"]}, the same author as "{seed["title"]}".'
    if shared_subject and shared_subject in book.get("subjects", []):
        return f'Shares the "{shared_subject}" theme with "{seed["title"]}".'
    return f'Recommended based on similarity to "{seed["title"]}".'


def recommend_from_open_library(query, top_n=6):
    seed = find_seed_book(query)
    if not seed:
        return []

    similar, shared_subject, first_author = find_similar_books_online(seed, top_n=top_n)

    for b in similar:
        b["reason"] = build_reason_online(b, seed, shared_subject, first_author)
        b.pop("subjects", None)
        b.pop("_key", None)

    return similar


# =========================================================
# 4. "By Genre" tab: the query itself IS the genre/subject
# =========================================================
def recommend_by_genre(genre, top_n=6):
    docs = open_library_search(f'subject:"{genre}"', limit=top_n * 2)
    results = []
    seen_titles = set()

    for doc in docs:
        b = parse_doc(doc)
        if b["title"].lower() not in seen_titles:
            b["reason"] = f'Tagged under the "{genre}" genre on Open Library.'
            b.pop("subjects", None)
            results.append(b)
            seen_titles.add(b["title"].lower())
        if len(results) >= top_n:
            break

    for b in results:
        b["description"] = get_work_description(b.pop("_key", ""))

    return results


# =========================================================
# 4b. "Authors" page: search for every book we can find by one author
# =========================================================
def recommend_by_author(author_name, top_n=12):
    docs = open_library_search(f'author:"{author_name}"', limit=top_n * 2)
    results = []
    seen_titles = set()

    for doc in docs:
        b = parse_doc(doc)
        if b["title"].lower() not in seen_titles:
            b["reason"] = f'By {b["author"]}.'
            b.pop("subjects", None)
            results.append(b)
            seen_titles.add(b["title"].lower())
        if len(results) >= top_n:
            break

    for b in results:
        b["description"] = get_work_description(b.pop("_key", ""))

    return results


# =========================================================
# 5. "By Mood" tab: free-text search matching the described feeling
# =========================================================
def recommend_by_mood(mood, top_n=6):
    docs = open_library_search(mood, limit=top_n * 2)
    results = []
    seen_titles = set()

    for doc in docs:
        b = parse_doc(doc)
        if b["title"].lower() not in seen_titles:
            b["reason"] = f'Matches the mood you described: "{mood}".'
            b.pop("subjects", None)
            results.append(b)
            seen_titles.add(b["title"].lower())
        if len(results) >= top_n:
            break

    for b in results:
        b["description"] = get_work_description(b.pop("_key", ""))

    return results


# =========================================================
# 6. "Explore" tab: open-ended discovery, works with or without a query
# =========================================================
DEFAULT_EXPLORE_TOPICS = ["bestselling fiction", "award winning novels", "popular science"]

def recommend_explore(topic, top_n=6):
    import random
    search_term = topic or random.choice(DEFAULT_EXPLORE_TOPICS)

    docs = open_library_search(search_term, limit=top_n * 2)
    results = []
    seen_titles = set()

    for doc in docs:
        b = parse_doc(doc)
        if b["title"].lower() not in seen_titles:
            b["reason"] = (
                f'A pick for exploring "{topic}".' if topic
                else "Handpicked for exploring something new."
            )
            b.pop("subjects", None)
            results.append(b)
            seen_titles.add(b["title"].lower())
        if len(results) >= top_n:
            break

    for b in results:
        b["description"] = get_work_description(b.pop("_key", ""))

    return results


# =========================================================
# 7. API endpoints
# =========================================================
@app.route("/api/recommend", methods=["POST"])
def get_recommendations():
    data = request.get_json(force=True)
    query = (data.get("query") or "").strip()
    mode = (data.get("mode") or "similar").strip().lower()

    try:
        if mode == "similar":
            if not query:
                return jsonify({"error": "Please provide a book you enjoyed."}), 400

            # Try the local Kaggle dataset first
            dataset_results = recommend_from_dataset(query)
            if dataset_results:
                return jsonify(dataset_results)

            # Fall back to Open Library if the dataset had nothing close enough
            return jsonify(recommend_from_open_library(query))

        elif mode == "genre":
            if not query:
                return jsonify({"error": "Please tell us a genre you're interested in."}), 400
            return jsonify(recommend_by_genre(query))

        elif mode == "author":
            if not query:
                return jsonify({"error": "Please tell us an author's name."}), 400
            return jsonify(recommend_by_author(query))

        elif mode == "mood":
            if not query:
                return jsonify({"error": "Please describe the mood or experience you want."}), 400
            return jsonify(recommend_by_mood(query))

        elif mode == "explore":
            # Explore works even with an empty query (random surprise pick)
            return jsonify(recommend_explore(query))

        else:
            return jsonify({"error": f"Unknown mode: {mode}"}), 400

    except requests.RequestException as e:
        return jsonify({"error": "Failed to reach Open Library", "detail": str(e)}), 502


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "books_loaded": len(books)})


if __name__ == "__main__":
    app.run(debug=True, port=5000)