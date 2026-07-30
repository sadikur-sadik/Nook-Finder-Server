# 📚 NookFinder API Server (Backend)
### High-Performance stand-alone Express server powered by Native MongoDB and Groq Llama 3.1

This is the official Backend API server for **NookFinder**, a full-stack, industry-ready platform bridging the gap between remote workers and quiet, welcoming workspace "nooks" (independent cafés, public libraries, hotel lobbies, and study spaces).

---

## 🚀 Key Responsibilities & Capabilities

### 🛡️ Database-Native Session Authentication Middleware
- **Better Auth Integration:** Authorizes Express requests directly against the Better-Auth database collections (`"session"` and `"user"`).
- **Graceful Expiration Checks:** Decodes incoming cookies (`better-auth.session_token` / `session_token`) and headers (`Authorization: Bearer <token>`) and verifies token validity and database timestamps natively without library bloat.
- **Robust User Hydration:** Populates `req.user` with both raw database `_id` profiles (ObjectId formats) and backward-compatible fields (`userId`, `userName`, `userEmail`) to keep downstream controllers secure and compile-safe.

### 🤖 Agentic AI Capabilities (Powered by Groq & Llama 3.1)
The backend routes feature blazing-fast completions using Meta's **Llama 3.1 (8B Instant)** on Groq:
1. **AI recommendation Search (`POST /api/ai/recommend`):** Combines database nook telemetry with a list of workspace requirements to output matching nook IDs and reasonings in structured JSON format.
2. **AI Vibe Writer (`POST /api/ai/generate-description`):** Auto-writes a short vibe pitch and detailed remote worker description based on host-selected amenities and rough descriptions.
3. **AI Concierge Assistant (`POST /api/ai/chat`):** A multi-turn conversation platform assistant that validates sessions and guides remote workers on work etiquette and navigation routes.

### 🗃️ Native MongoDB Database Driver Queries
- Uses native `MongoClient` driver commands directly (bypassing Mongoose models) for raw performance.
- Implements flexible `$or` matching queries supporting both string representations and BSON `ObjectId` lookups, preventing details lookup failures (404s).

---

## 🛠️ Technology Stack
*   **Runtime Environment:** Node.js (TypeScript v5)
*   **Web Framework:** Express.js (v4)
*   **Database:** MongoDB (Native MongoClient driver)
*   **Session Decoding:** jose-cjs
*   **AI Integration:** Groq completions endpoint via native `fetch`
*   **Deployment Target:** Vercel serverless functions (`vercel.json`)

---

## 📦 Project Setup (Local Development Guide)

### 📋 Prerequisites
- Node.js (v18.x or higher)
- MongoDB Atlas URI
- Git

### 🔧 Installation & Build
1. Clone the repository:
   ```bash
   git clone https://github.com/sadikur-sadik/Nook-Finder-Server.git
   cd Nook-Finder-Server
   ```
2. Install npm packages:
   ```bash
   npm install
   ```
3. Configure environment variables: Create a `.env` file in the root of the backend folder:
   ```env
   PORT=5000
   MONGODB_URI=mongodb+srv://<username>:<password>@cluster.mongodb.net/nookfinder
   GROQ_API_KEY=gsk_your_actual_groq_api_key_here
   ```
4. Build the TypeScript source:
   ```bash
   npm run build
   ```
5. Run the server:
   - Development mode (with live reload): `npm run dev`
   - Production mode: `npm start`

---

## ☁️ Vercel Serverless Deployment
This repository is pre-configured with a `vercel.json` routing configuration to deploy natively to Vercel:
- **Serverless Wrapper:** Exports the default Express `app` instance, allowing it to compile as a serverless function inside `@vercel/node`.
- **CORS Headers:** Explicitly opens options preflight and methods configuration for your deployed frontend web client (`https://nook-finder.vercel.app`).

## 🛣️ API Endpoints

### 📍 Nook Workspaces
*   **POST /api/nooks** - Creates a new nook workspace (Requires auth).
*   **GET /api/nooks** - Searches, filters, and sorts public nook workspaces.
*   **GET /api/nooks/user-owned** - Retrieves nook workspaces owned by the logged-in user (Requires auth).
*   **GET /api/nooks/:id** - Retrieves details of a specific nook by ID.
*   **PUT /api/nooks/:id** - Updates an owned nook workspace (Requires auth).
*   **DELETE /api/nooks/:id** - Deletes an owned nook workspace (Requires auth).

### 📍 Bookings
*   **POST /api/bookings** - Generates a secure booking ticket code (e.g. NF-XXXXX) and creates a booking (Requires auth).
*   **GET /api/bookings/my-tickets** - Retrieves booking tickets for the logged-in user (Requires auth).

## 🔐 Environment Variables Detail
*   PORT - Local server listener port (defaults to 5000).
*   MONGODB_URI - MongoDB Atlas connection string.
*   JWT_SECRET / BETTER_AUTH_SECRET - Secrets used to sign and verify session tokens.
*   GROQ_API_KEY - API token used for Llama AI assistant recommendations.

## 🔍 Troubleshooting
*   **CORS Blocked**: Verify that your client origin is explicitly listed in llowedOrigins inside index.ts.
*   **Database Connectivity**: Ensure that the IP address of your runtime environment is whitelisted in your MongoDB Atlas network settings.
