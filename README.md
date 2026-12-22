# Zink

Zink is a small web app. It turns an image into a text code. The text code turns back into the same image, pixel for pixel.

Everything runs in the browser. There is no server, no account and no upload. The image never leaves the device.

## Run it

Open `index.html` in a browser. That is all.

If you want a local server (some browsers limit file access), run:

```
python3 -m http.server 3000
```

Then open http://localhost:3000.

## Deploy it

The app is four static files: `index.html`, `styles.css`, `app.js`, `favicon.svg`.

- **Netlify**: drag this folder into app.netlify.com/drop.
- **Vercel**: run `npx vercel` in this folder and accept the static defaults.
- **GitHub Pages**: push the folder to a repo, then turn on Pages for the `main` branch root.
- Any static host or web server works. No build step.

## Files

- `index.html` — the page.
- `styles.css` — the look.
- `app.js` — all the logic: encode, decode and the password lock.
- `favicon.svg` — the icon in the browser tab.
- `LICENSE` — MIT.

## How it works

1. You pick a PNG, JPG, WebP or GIF.
2. The app reads the pixels and tries these lossless forms:
   - the original file, compressed;
   - a lossless WebP of the pixels, compressed;
   - a lossless PNG of the pixels, compressed.
   Every re-encode is decoded again and compared before it is used, so it cannot silently lose detail.
3. The smallest result goes into a small header (format, compression type, pixel hash) and becomes base64 text.
4. If you type a password, the compressed bytes are locked first, then written as base64.
5. The app rebuilds the code in the same tab and compares a SHA-256 hash of the pixels. A green "Exact match" badge means the rebuild is pixel-identical.
6. You move the code as a file: press **Download .txt** on the encode tab, then press **Open .txt file** on the decode tab. The app shows the image, its size and the match check, then lets you download it. There is no copy button, so a code cannot be cut short by a copy.

## The honest limit

Base64 text is about 33% bigger than the bytes it carries. So the text is only smaller than the image when the compression saves more than that.

- Photos saved as high quality JPG are already compressed. Their text code will usually be **bigger** than the original.
- PNG screenshots, flat art and unoptimized PNGs usually get **much smaller**.
- A GIF can be animated. The app then keeps the original file, so the code is exact but rarely smaller.

Exact rebuild means lossless. Some images get smaller, some get bigger. The app always shows the real number.

## Password lock

The encode tab has an optional password. The app compresses the image first, then locks the compressed bytes. The lock uses two standard browser tools:

- PBKDF2-SHA256 turns your password into a 256-bit key. It runs 250,000 times, so guessing is slow.
- AES-GCM locks the bytes with that key and adds a check tag. A wrong password fails at once, and a changed code also fails.

Each code gets a new random salt and a new random iv, so the same image and password give a different code every time.

The password is not stored anywhere. The app does not send it, save it or write it into the code. It is only used in this tab.

The code changes as you type the password. A badge over the code reads "Locked" when the code has a lock. Spaces at the start and end of a password are ignored, so an accidental space does not lock you out.

Run the app on https or on localhost. Browsers turn off these crypto tools on plain `http://` pages.

The lock keeps people out. It does not hide the size of the image, and a weak password is still weak.

## Code checks

Every code carries its own length and a CRC32 checksum. So a problem with a paste gives the right message:

- **This code is cut off.** Part of the code is missing. Download the `.txt` again.
- **This code is damaged.** A character changed. Download the `.txt` again.
- **Wrong password.** The code is whole, but the password does not open it.

A cut code used to fail with the wrong password message. Now the app says what is wrong.

The code keeps the pixels. A re-encoded copy (WebP or PNG) does not keep the original metadata: EXIF data, color profiles and animation are not stored. When the original file is the smallest choice, the download is the original file byte for byte.
