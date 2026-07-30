import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import { MongoClient, ObjectId } from 'mongodb';
import dotenv from 'dotenv';
import { jwtVerify } from 'jose-cjs';

dotenv.config();

const MONGODB_URI = process.env.MONGODB_URI;

if (!MONGODB_URI) {
  console.error("MONGODB_URI environment variable is missing!");
  process.exit(1);
}

// 1. DATABASE CONNECTIVITY
const client = new MongoClient(MONGODB_URI);
export const db = client.db("nookfinder");

let isConnected = false;
async function connectToMongoDB() {
  if (isConnected) return;
  try {
    await client.connect();
    isConnected = true;
    console.log("Connected successfully to MongoDB Atlas database from Express root.");
  } catch (err) {
    console.error("Failed to connect to MongoDB Atlas:", err);
    throw err;
  }
}

async function disconnectFromMongoDB() {
  try {
    await client.close();
    console.log("MongoDB connection closed gracefully.");
  } catch (err) {
    console.error("Error closing MongoDB connection:", err);
  }
}

// 2. TYPES AND MIDDLEWARE
export interface UserSessionProfile {
  _id: ObjectId;
  name: string;
  email: string;
  image?: string;
  createdAt: Date;
  updatedAt: Date;
  userId: string;
  userName: string;
  userEmail: string;
}

export interface AuthRequest extends Request {
  user?: UserSessionProfile;
  sessionToken?: string;
}

const app = express();

const allowedOrigins = [
  'http://localhost:3000',
  'http://127.0.0.1:3000',
  'https://nook-finder.vercel.app',
  process.env.FRONTEND_URL
].filter(Boolean) as string[];

app.use(cors({
  origin: (origin, callback) => {
    if (!origin) return callback(null, true);
    const isAllowed = allowedOrigins.includes(origin) || 
                      (origin.endsWith('.vercel.app') && !origin.includes('//vercel.app')) ||
                      /^http:\/\/localhost(:\d+)?$/.test(origin) ||
                      /^http:\/\/127\.0\.0\.1(:\d+)?$/.test(origin);
    if (!isAllowed) {
      const msg = `The CORS policy for this site does not allow access from origin: ${origin}`;
      return callback(new Error(msg), false);
    }
    return callback(null, true);
  },
  credentials: true
}));

app.use(express.json());

// Global MongoDB lazy connection middleware (for Vercel Serverless environment support)
// Middleware that initializes/verifies the MongoDB connection on demand.
// This is critical for Vercel's serverless scale-to-zero environment, preventing cold-start timeouts.
app.use(async (_req: Request, _res: Response, next: NextFunction) => {
  try {
    await connectToMongoDB();
    next();
  } catch (err) {
    next(err);
  }
});

// Hybrid Authentication Middleware
// Hybrid Authentication Middleware: Resolves user sessions by checking Bearer tokens,
// fallback cookies, verifying JWT signatures, or looking up session tokens in the database.
export async function authMiddleware(req: AuthRequest, res: Response, next: NextFunction) {
  try {
    let token: string | null = null;

    // 1. Try to extract token from Authorization: Bearer <token> Header
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      token = authHeader.split(' ')[1];
    }

    // 2. If missing, fallback to parsing the Better-Auth session cookie
    if (!token && req.headers.cookie) {
      const cookies = Object.fromEntries(
        req.headers.cookie.split(';').map(c => {
          const parts = c.trim().split('=');
          return [parts[0], parts.slice(1).join('=')];
        })
      );
      token = cookies['better-auth.session_token'] || cookies['session_token'] || null;
    }

    console.log("[Backend Auth Middleware] Extracted token/JWT:", token);
    console.log("[Backend Auth Middleware] req.headers.authorization:", req.headers.authorization);
    console.log("[Backend Auth Middleware] req.headers.cookie:", req.headers.cookie);

    if (!token) {
      console.warn("[Auth Middleware] Authorization token or cookie is missing.");
      return res.status(401).json({ error: "Authentication session is required." });
    }

    let userId: string | null = null;

    // 3. Direct DB Lookup in the 'session' collection first
    try {
      const sessionDoc = await db.collection("session").findOne({ token: token });
      if (sessionDoc) {
        if (sessionDoc.expiresAt && new Date(sessionDoc.expiresAt) < new Date()) {
          console.warn("[Auth Middleware] Session found but it is expired.");
        } else {
          userId = sessionDoc.userId;
          console.log("[Auth Middleware] Session token looked up successfully in DB for user ID:", userId);
        }
      }
    } catch (dbErr: any) {
      console.error("[Auth Middleware] Database session lookup error:", dbErr.message);
    }

    // 4. Fallback to JWT Verification (if not found in DB session and looks like a JWT)
    if (!userId && token.includes('.')) {
      try {
        const secret = process.env.BETTER_AUTH_SECRET || process.env.JWT_SECRET || 'fallback-secret';
        const secretKey = new TextEncoder().encode(secret);
        const { payload } = await jwtVerify(token, secretKey);
        if (payload) {
          userId = (payload.userId || payload.sub || (payload.user as any)?.id) as string;
          console.log("[Auth Middleware] JWT verified successfully for user ID:", userId);
        }
      } catch (jwtError: any) {
        console.error(`[Auth Middleware] JWT verification failed: ${jwtError.message}`);
      }
    }

    if (!userId) {
      console.warn("[Auth Middleware] Invalid session or token.");
      return res.status(401).json({ error: "Unauthorized: Invalid or expired session token." });
    }

    // 5. Query the 'user' collection using the resolved userId (supporting both string and ObjectId check)
    const userIdStr = userId;
    let userIdObj: any = null;
    try {
      userIdObj = new ObjectId(userId);
    } catch (_) {}

    const userDoc = await db.collection("user").findOne({
      $or: [
        { _id: userIdStr },
        { _id: userIdObj },
        { id: userIdStr }
      ]
    });

    if (!userDoc) {
      console.warn(`[Auth Middleware] User not found for ID: ${userId}`);
      return res.status(401).json({ error: "Authenticated user profile not found." });
    }

    // 6. Attach the fully hydrated user document and token to the request
    req.user = {
      _id: userDoc._id,
      name: userDoc.name,
      email: userDoc.email,
      image: userDoc.image,
      createdAt: userDoc.createdAt,
      updatedAt: userDoc.updatedAt,
      userId: userDoc._id.toString(),
      userName: userDoc.name || 'Anonymous User',
      userEmail: userDoc.email || ''
    };
    req.sessionToken = token;

    console.log(`[Auth Middleware] User "${req.user.name}" authorized successfully.`);
    return next();

  } catch (error) {
    console.error("Critical failure in authMiddleware:", error);
    return res.status(500).json({ error: "Authentication server encountered an error." });
  }
}

// 3. ROUTE ENDPOINTS

// POST: Add a new Nook
// POST: Add a new nook workspace. Validates coordinates, amenities, and owner session context.
app.post('/api/nooks', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const {
      name, type, address, noiseLevel, outletDensity, wifiSpeed,
      openingTime, closingTime, foodAvailable, vibe, description, imageUrl,
      timezone, fees
    } = req.body;

    if (!name || !type || !address || !noiseLevel || !outletDensity || !wifiSpeed || !openingTime || !closingTime || !description || !imageUrl) {
      return res.status(400).json({ error: "Missing required workspace parameters" });
    }

    if (!req.user) {
      return res.status(401).json({ error: "User session context missing" });
    }

    const nooksCollection = db.collection("nooks");
    const doc = {
      name,
      type,
      address,
      noiseLevel,
      outletDensity,
      wifiSpeed: Number(wifiSpeed),
      openingTime,
      closingTime,
      foodAvailable: Boolean(foodAvailable),
      vibe: vibe || "",
      description,
      imageUrl,
      timezone: timezone || "UTC",
      fees: fees || { type: "none" },
      userId: req.user.userId,
      userName: req.user.userName,
      userEmail: req.user.userEmail,
      createdAt: new Date().toISOString()
    };

    const result = await nooksCollection.insertOne(doc);
    return res.status(201).json({
      success: true,
      id: result.insertedId,
      message: "Workspace nooks mapped successfully"
    });

  } catch (error) {
    console.error("Error creating nook:", error);
    return res.status(500).json({ error: "Internal Server Error" });
  }
});

// GET: Public Search/Filtering/Sorting
app.get('/api/nooks', async (req: Request, res: Response) => {
  try {
    const { search, noiseLevel, outletDensity, sortBy, sortOrder } = req.query;

    const query: any = {};

    // Search query matching regex
    if (search && typeof search === "string") {
      const regex = new RegExp(search, "i");
      query.$or = [
        { name: regex },
        { address: regex },
        { vibe: regex }
      ];
    }

    if (noiseLevel && typeof noiseLevel === "string" && noiseLevel !== "all") {
      query.noiseLevel = noiseLevel;
    }

    if (outletDensity && typeof outletDensity === "string" && outletDensity !== "all") {
      query.outletDensity = outletDensity;
    }

    const sort: any = {};
    if (sortBy && typeof sortBy === "string" && sortBy !== "none") {
      const order = sortOrder === "desc" ? -1 : 1;
      sort[sortBy] = order;
    } else {
      sort.createdAt = -1;
    }

    const nooksCollection = db.collection("nooks");
    const nooks = await nooksCollection.find(query).sort(sort).toArray();

    return res.status(200).json({
      success: true,
      data: nooks
    });

  } catch (error) {
    console.error("Error querying nooks:", error);
    return res.status(500).json({ error: "Internal Server Error" });
  }
});

// GET: User-Owned Workspace Nooks
app.get('/api/nooks/user-owned', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) {
      return res.status(401).json({ error: "User session context missing" });
    }

    const nooksCollection = db.collection("nooks");
    const userNooks = await nooksCollection.find({ userId: req.user.userId }).sort({ createdAt: -1 }).toArray();

    return res.status(200).json({
      success: true,
      data: userNooks
    });

  } catch (error) {
    console.error("Error loading user-owned nooks:", error);
    return res.status(500).json({ error: "Internal Server Error" });
  }
});

// GET: Retrieve a single workspace nook by ID
app.get('/api/nooks/:id', async (req: Request, res: Response) => {
  try {
    const { id } = req.params;

    if (!id) {
      return res.status(400).json({ error: "Nook ID is required" });
    }

    const nooksCollection = db.collection("nooks");
    const query: any = {
      $or: [
        { _id: id },               // Match raw string (for seed data)
        { _id: new ObjectId(id) }  // Match BSON ObjectId (for form-created data)
      ]
    };

    const nook = await nooksCollection.findOne(query);

    if (!nook) {
      return res.status(404).json({ error: "Nook workspace not found" });
    }

    return res.status(200).json(nook);
  } catch (error) {
    console.error("Error retrieving nook by ID:", error);
    return res.status(500).json({ error: "Internal Server Error" });
  }
});

// DELETE: Deletes an owned Nook document
app.delete('/api/nooks/:id', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const { id } = req.params;
    if (!id) {
      return res.status(400).json({ error: "Nook ID parameter is required" });
    }

    if (!req.user) {
      return res.status(401).json({ error: "User session context missing" });
    }

    const nooksCollection = db.collection("nooks");
    let nookQuery: any = { _id: id };
    try {
      if (ObjectId.isValid(id)) {
        nookQuery = {
          $or: [
            { _id: id },
            { _id: new ObjectId(id) }
          ]
        };
      }
    } catch (_) {}

    const nook = await nooksCollection.findOne(nookQuery);

    if (!nook) {
      return res.status(404).json({ error: "Nook workspace not found" });
    }

    if (nook.userId !== req.user.userId) {
      return res.status(403).json({ error: "Forbidden: You do not own this nook listing" });
    }

    const result = await nooksCollection.deleteOne(nookQuery);
    if (result.deletedCount === 1) {
      return res.status(200).json({
        success: true,
        message: "Workspace nook deleted successfully from database"
      });
    } else {
      return res.status(500).json({ error: "Deletion failed" });
    }

  } catch (error) {
    console.error("Error deleting nook:", error);
    return res.status(500).json({ error: "Internal Server Error" });
  }
});

// PUT: Update an owned Nook document
app.put('/api/nooks/:id', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const { id } = req.params;
    if (!id) {
      return res.status(400).json({ error: "Nook ID parameter is required" });
    }

    if (!req.user) {
      return res.status(401).json({ error: "User session context missing" });
    }

    const {
      name, type, address, noiseLevel, outletDensity, wifiSpeed,
      openingTime, closingTime, foodAvailable, vibe, description, imageUrl,
      timezone, fees
    } = req.body;

    if (!name || !type || !address || !noiseLevel || !outletDensity || !wifiSpeed || !openingTime || !closingTime || !description || !imageUrl) {
      return res.status(400).json({ error: "Missing required workspace parameters" });
    }

    const nooksCollection = db.collection("nooks");
    let nookQuery: any = { _id: id };
    try {
      if (ObjectId.isValid(id)) {
        nookQuery = {
          $or: [
            { _id: id },
            { _id: new ObjectId(id) }
          ]
        };
      }
    } catch (_) {}

    const nook = await nooksCollection.findOne(nookQuery);

    if (!nook) {
      return res.status(404).json({ error: "Nook workspace not found" });
    }

    if (nook.userId !== req.user.userId) {
      return res.status(403).json({ error: "Forbidden: You do not own this nook listing" });
    }

    const updateDoc = {
      $set: {
        name,
        type,
        address,
        noiseLevel,
        outletDensity,
        wifiSpeed: Number(wifiSpeed),
        openingTime,
        closingTime,
        foodAvailable: Boolean(foodAvailable),
        vibe: vibe || "",
        description,
        imageUrl,
        timezone: timezone || "UTC",
        fees: fees || { type: "none" },
        updatedAt: new Date().toISOString()
      }
    };

    const result = await nooksCollection.updateOne(nookQuery, updateDoc);
    if (result.matchedCount === 1) {
      return res.status(200).json({
        success: true,
        message: "Workspace nook updated successfully"
      });
    } else {
      return res.status(500).json({ error: "Update failed" });
    }

  } catch (error) {
    console.error("Error updating nook:", error);
    return res.status(500).json({ error: "Internal Server Error" });
  }
});

// PATCH: Partial update of an owned Nook document
app.patch('/api/nooks/:id', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const { id } = req.params;
    if (!id) {
      return res.status(400).json({ error: "Nook ID parameter is required" });
    }

    if (!req.user) {
      return res.status(401).json({ error: "User session context missing" });
    }

    const nooksCollection = db.collection("nooks");
    let nookQuery: any = { _id: id };
    try {
      if (ObjectId.isValid(id)) {
        nookQuery = {
          $or: [
            { _id: id },
            { _id: new ObjectId(id) }
          ]
        };
      }
    } catch (_) {}

    const nook = await nooksCollection.findOne(nookQuery);

    if (!nook) {
      return res.status(404).json({ error: "Nook workspace not found" });
    }

    if (nook.userId !== req.user.userId) {
      return res.status(403).json({ error: "Forbidden: You do not own this nook listing" });
    }

    // Build dynamic update document based on fields present in request body
    const allowedFields = [
      'name', 'type', 'address', 'noiseLevel', 'outletDensity',
      'wifiSpeed', 'openingTime', 'closingTime', 'foodAvailable',
      'vibe', 'description', 'imageUrl', 'timezone', 'fees'
    ];

    const updateFields: any = {};
    for (const field of allowedFields) {
      if (req.body[field] !== undefined) {
        if (field === 'wifiSpeed') {
          updateFields[field] = Number(req.body[field]);
        } else if (field === 'foodAvailable') {
          updateFields[field] = Boolean(req.body[field]);
        } else {
          updateFields[field] = req.body[field];
        }
      }
    }

    if (Object.keys(updateFields).length === 0) {
      return res.status(400).json({ error: "No update fields provided" });
    }

    updateFields.updatedAt = new Date().toISOString();

    const result = await nooksCollection.updateOne(nookQuery, { $set: updateFields });
    if (result.matchedCount === 1) {
      return res.status(200).json({
        success: true,
        message: "Workspace nook patched successfully",
        updatedFields: Object.keys(updateFields)
      });
    } else {
      return res.status(500).json({ error: "Patch update failed" });
    }

  } catch (error) {
    console.error("Error patching nook:", error);
    return res.status(500).json({ error: "Internal Server Error" });
  }
});




// 1. The Main AI Recommendation Route
// POST: AI Assistant search. Leverages Groq completions to match user workday goals with catalog nooks.
app.post('/api/ai/recommend', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const { goals } = req.body;
    console.log("[AI Assistant] Received search query/goals:", goals);

    if (!goals || typeof goals !== 'string' || !goals.trim()) {
      return res.status(400).json({ error: "Invalid goals parameter" });
    }

    if (!req.user) {
      return res.status(401).json({ error: "User session context missing" });
    }

    // Retrieve raw database nooks context
    const nooksCollection = db.collection("nooks");
    const allNooks = await nooksCollection.find({}).toArray();
    console.log(`[AI Assistant] Retrieved ${allNooks.length} nooks from database.`);

    // Pre-query Check: If no workspaces are registered, short-circuit
    if (!allNooks || allNooks.length === 0) {
      return res.status(200).json({
        success: true,
        reasoning: "There are currently no workspaces registered in our database. Please add some nooks first!",
        nooks: []
      });
    }

    // Map raw list to compact layout matching the requested interface
    interface CompactNook {
      id: string;
      name: string;
      type: string;
      address: string;
      noiseLevel: string;
      outletDensity: string;
      wifiSpeed: string;
      wifiSpeedVal: number;
      openingTime: string;
      closingTime: string;
      foodAvailable: string;
      vibe: string;
      description: string;
      feeType: "none" | "hourly" | "daily" | "weekly" | "monthly";
      feeAmount?: number;
      timezone: string;
    }

    const compactNooks: CompactNook[] = allNooks.map(n => {
      const fees = n.fees || { type: "none" };
      return {
        id: n._id.toString(),
        name: n.name,
        type: n.type,
        address: n.address || "",
        noiseLevel: n.noiseLevel,
        outletDensity: n.outletDensity,
        wifiSpeed: `${Number(n.wifiSpeed) || 0} Mbps`,
        wifiSpeedVal: Number(n.wifiSpeed) || 0,
        openingTime: n.openingTime || "",
        closingTime: n.closingTime || "",
        foodAvailable: n.foodAvailable ? "Yes" : "No",
        vibe: n.vibe || "",
        description: n.description || "",
        feeType: fees.type,
        feeAmount: fees.amount,
        timezone: n.timezone || "UTC"
      };
    });

    const prompt = `
You are the NookFinder Daily Productivity Matcher assistant.
Your task is to analyze the user's query/goals and recommend the most suitable workspaces from our catalog.

User's Query / Workday Goals:
"${goals}"

Workspace Catalog (JSON format):
${JSON.stringify(compactNooks, null, 2)}

Instructions:
1. Parse the user's query/goals carefully. It could represent general workday goals (e.g., "somewhere quiet to make calls"), specific keywords/phrases (e.g., "Abundant Power", "Dhanmondi"), or numbers/codes (e.g., "75" or "180").
2. Judge every single word and field of each item in the workspace catalog. Inspect the name, type, address, noise level, outlet density, wifi speed, opening/closing times, food availability, vibe, description, and fees.
3. Match keywords and numbers precisely:
   - If the user writes "75" or "75 Mbps", look for any workspace with a wifiSpeed containing "75" or a wifiSpeedVal of 75, or "75" in its address/description/name.
   - If the user writes "Abundant Power", look for workspaces that have an outletDensity of "Abundant" or mentions of "power", "outlets", "sockets", "charging" in their name, vibe, or description.
   - If the user writes "Dhanmondi" or "Dhaka" or "Green Corner", match it to workspaces containing those terms in their address, name, or description.
4. Recommend up to 2 workspaces that match the query best. If only 1 workspace matches the specific query (especially for strict/literal keyword matches), you may return just that 1 workspace ID in 'recommendedNookIds'. If no workspace matches, you can return an empty list.
5. Write a professional reasoning explanation explaining how the recommended workspaces match the user's query.
`;

    const groqApiKey = process.env.GROQ_API_KEY;
    if (!groqApiKey) {
      console.error("GROQ_API_KEY is missing from server environment variables.");
      return res.status(500).json({ error: "Groq API key configuration is missing on the server." });
    }

    console.log("[AI Assistant] Dispatching recommendation search to Groq OpenAI completions...");
    const response = await fetch("https://api.groq.com/openai/v1/chat/completions", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${groqApiKey}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        model: "llama-3.1-8b-instant",
        messages: [
          {
            role: "system",
            content: "You are the NookFinder Daily Productivity Matcher assistant. Return JSON output matching this schema: {'reasoning': 'Detailed match explanation string', 'recommendedNookIds': ['nook_id_1', 'nook_id_2']}. Do not include markdown code block syntax (such as \`\`\`json) in the response."
          },
          { role: "user", content: prompt }
        ],
        response_format: { type: "json_object" },
        temperature: 0.7,
        max_tokens: 800
      })
    });

    if (!response.ok) {
      const errText = await response.text();
      throw new Error(`Groq API returned HTTP error ${response.status}: ${errText}`);
    }

    const responseData: any = await response.json();
    const responseText = responseData.choices[0].message.content.trim();
    console.log("[AI Assistant] Raw Response received from Groq:", responseText);

    // Safe JSON cleaning and parsing
    const cleanJSON = responseText.replace(/```json|```/gi, "").trim();
    let parsedOutput: { reasoning: string; recommendedNookIds: string[] };
    try {
      parsedOutput = JSON.parse(cleanJSON);
    } catch (parseError) {
      console.error("[AI Assistant] JSON Parsing failed. Attempting regex extraction...", responseText, parseError);
      const idMatch = responseText.match(/"recommendedNookIds":\s*\[([^\]]+)\]/);
      const reasoningMatch = responseText.match(/"reasoning":\s*"([^"]+)"/);
      const extractedIds = idMatch ? idMatch[1].replace(/"/g, "").split(",").map((id: string) => id.trim()) : [];
      const extractedReasoning = reasoningMatch ? reasoningMatch[1] : "Matched based on search criteria.";
      parsedOutput = { reasoning: extractedReasoning, recommendedNookIds: extractedIds };
    }

    const recommendedIds = parsedOutput.recommendedNookIds || [];
    console.log("[AI Assistant] AI Recommended IDs:", recommendedIds);
    
    // Hydrate database records using both string and ObjectId lookups ($or)
    const hex24Regex = /^[0-9a-fA-F]{24}$/;
    const validIds = recommendedIds.filter((id: any) => typeof id === 'string' && hex24Regex.test(id));

    if (validIds.length === 0) {
      return res.status(200).json({
        success: true,
        reasoning: parsedOutput.reasoning,
        nooks: []
      });
    }

    const queryConditions: any[] = [];
    validIds.forEach(id => {
      queryConditions.push({ _id: id }); // String check (for seed data)
      try {
        queryConditions.push({ _id: new ObjectId(id) }); // ObjectId check (for form-created data)
      } catch (e) {}
    });

    // Query using $or to support both ID formats concurrently
    const matchedNooks = await nooksCollection.find({ $or: queryConditions }).toArray();
    console.log(`[AI Assistant] Hydrated ${matchedNooks.length} matched nooks from MongoDB.`);

    // Map `_id` to string for easier frontend serialization
    const hydratedNooks = matchedNooks.map(n => ({
      ...n,
      _id: n._id.toString()
    }));

    return res.status(200).json({
      success: true,
      reasoning: parsedOutput.reasoning,
      nooks: hydratedNooks
    });

  } catch (error) {
    console.error("Error in AI recommendation endpoint:", error);
    return res.status(500).json({ error: "Failed to generate recommendations. Please try again shortly." });
  }
});

// POST: AI Chat Assistant (Platform Concierge)
app.post('/api/ai/chat', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const { history, newMessage } = req.body;
    console.log("[AI Chat] Received query:", newMessage);

    // Simple Authentication Check: Just ensure a session exists (NO role-based checks)
    if (!req.user) {
      return res.status(401).json({ error: "Authentication session required." });
    }

    if (!newMessage || typeof newMessage !== 'string' || !newMessage.trim()) {
      return res.status(400).json({ error: "Invalid message parameter." });
    }

    const apiKey = process.env.GROQ_API_KEY;
    if (!apiKey) {
      return res.status(500).json({ error: "Groq API key is missing on the server." });
    }

    // Map history to standard OpenAI roles ("user" and "assistant")
    const messages = [
      { 
        role: "system", 
        content: "You are the NookFinder Platform Concierge, a helpful, polite, and professional assistant designed to help remote workers find and book workspaces. Help users navigate the platform: Home (/), All Nooks (/nooks), About (/about), Add Nook (/items/add), Manage Nooks (/items/manage), and My Tickets (/bookings/my-tickets). Remind users that booking a nook requires a logged-in account, and once booked, they are redirected to their Tickets page to download their PDF/Image passes. Offer general advice on remote-work etiquette in cafes, libraries, and public spaces." 
      },
      ...history.map((msg: any) => ({
        role: msg.role === 'user' ? 'user' : 'assistant',
        content: msg.content
      })),
      { role: "user", content: newMessage }
    ];

    console.log("[AI Chat] Dispatching request to Groq OpenAI completions...");
    const response = await fetch("https://api.groq.com/openai/v1/chat/completions", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${apiKey}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        model: "llama-3.1-8b-instant", // High-performance, blazing fast model
        messages,
        temperature: 0.7,
        max_tokens: 800
      })
    });

    if (!response.ok) {
      const errText = await response.text();
      throw new Error(`Groq API returned HTTP error ${response.status}: ${errText}`);
    }

    const data: any = await response.json();
    const reply = data.choices[0].message.content;
    
    console.log("[AI Chat] Response successfully generated.");
    return res.status(200).json({ response: reply.trim() });

  } catch (error: any) {
    console.error("Error in AI Chat Concierge endpoint:", error);
    return res.status(500).json({ error: "Failed to generate response. Please try again shortly." });
  }
});

// POST: Create a new workspace booking ticket
// POST: Create booking. Generates an 8-character unique alphanumeric ticket code starting with NF-.
app.post('/api/bookings', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const { nookId, bookingDate, feesPaid, timezone } = req.body;
    
    if (!nookId || !bookingDate || !feesPaid) {
      return res.status(400).json({ error: "Missing required booking details" });
    }

    if (!req.user) {
      return res.status(401).json({ error: "User session context missing" });
    }

    const nooksCollection = db.collection("nooks");
    let nookQuery: any = { _id: nookId };
    try {
      if (ObjectId.isValid(nookId)) {
        nookQuery = {
          $or: [
            { _id: nookId },
            { _id: new ObjectId(nookId) }
          ]
        };
      }
    } catch (_) {}

    const nook = await nooksCollection.findOne(nookQuery);

    if (!nook) {
      return res.status(404).json({ error: "Nook workspace not found" });
    }

    // Safely parse host/owner ID
    let ownerIdObj: any = nook.userId;
    try {
      if (typeof nook.userId === 'string' && ObjectId.isValid(nook.userId)) {
        ownerIdObj = new ObjectId(nook.userId);
      }
    } catch (_) {}

    // Generate secure 8-character ticket code starting with NF- (e.g. NF-82A9C)
    const chars = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    let codeStr = '';
    for (let i = 0; i < 5; i++) {
      codeStr += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    const ticketCode = `NF-${codeStr}`;

    let buyerIdParsed: any = req.user.userId;
    try {
      if (ObjectId.isValid(req.user.userId)) {
        buyerIdParsed = new ObjectId(req.user.userId);
      }
    } catch (_) {}

    let nookIdParsed: any = nookId;
    try {
      if (ObjectId.isValid(nookId)) {
        nookIdParsed = new ObjectId(nookId);
      }
    } catch (_) {}

    const bookingDoc = {
      nookId: nookIdParsed,
      nookName: nook.name,
      nookAddress: nook.address,
      buyerId: buyerIdParsed,
      buyerName: req.user.userName,
      buyerEmail: req.user.userEmail,
      ownerId: ownerIdObj,
      ownerName: nook.userName || 'Independent Owner',
      bookingDate,
      feesPaid,
      ticketCode,
      timezone: timezone || nook.timezone || 'UTC',
      createdAt: new Date()
    };

    const result = await db.collection("bookings").insertOne(bookingDoc);

    return res.status(201).json({
      success: true,
      bookingId: result.insertedId.toString()
    });

  } catch (error) {
    console.error("Error creating booking ticket:", error);
    return res.status(500).json({ error: "Internal Server Error in bookings server" });
  }
});

// GET: Retrieve bookings for the logged-in buyer
app.get('/api/bookings/my-tickets', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) {
      return res.status(401).json({ error: "User session context missing" });
    }

    const buyerIdObj = new ObjectId(req.user.userId);
    
    // Support queries matching both ObjectId and string formats
    const bookings = await db.collection("bookings").find({
      $or: [
        { buyerId: buyerIdObj },
        { buyerId: req.user.userId }
      ]
    }).sort({ createdAt: -1 }).toArray();

    return res.status(200).json(bookings);

  } catch (error) {
    console.error("Error retrieving user bookings:", error);
    return res.status(500).json({ error: "Internal Server Error in bookings server" });
  }
});

// POST: Generate workspace vibe and description using Groq AI
app.post('/api/ai/generate-description', authMiddleware, async (req: AuthRequest, res: Response) => {
  try {
    const { roughIdea, selectedTags } = req.body;

    if (!req.user) {
      return res.status(401).json({ error: "User session context missing" });
    }

    if (selectedTags && !Array.isArray(selectedTags)) {
      return res.status(400).json({ error: "selectedTags must be an array of strings" });
    }

    const groqApiKey = process.env.GROQ_API_KEY;
    if (!groqApiKey) {
      console.error("GROQ_API_KEY environment variable is missing!");
      return res.status(500).json({ error: "Groq API configuration is missing on the server" });
    }

    const tagsText = selectedTags && selectedTags.length > 0 ? selectedTags.join(", ") : "None specified";
    const ideaText = roughIdea ? roughIdea : "No additional details provided";

    const systemPrompt = `You are the NookFinder Workspace AI Content Writer.
Your task is to write a highly professional, inviting workspace profile.
You must return a raw JSON object and nothing else. Do not include markdown code block formatting (like \`\`\`json).
The JSON object must match this schema:
{
  "vibe": "A punchy, 1-sentence short vibe pitch under 120 characters.",
  "description": "A highly engaging, 3-4 sentence full description highlighting productivity factors."
}`;

    const userPrompt = `Selection tags: ${tagsText}
Rough description idea: ${ideaText}`;

    console.log("[AI Description] Dispatching request to Groq OpenAI completions...");
    const response = await fetch("https://api.groq.com/openai/v1/chat/completions", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${groqApiKey}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        model: "llama-3.1-8b-instant",
        messages: [
          { role: "system", content: systemPrompt },
          { role: "user", content: userPrompt }
        ],
        response_format: { type: "json_object" },
        temperature: 0.7,
        max_tokens: 800
      })
    });

    if (!response.ok) {
      const errText = await response.text();
      throw new Error(`Groq API returned HTTP error ${response.status}: ${errText}`);
    }

    const data: any = await response.json();
    const replyText = data.choices[0].message.content.trim();
    console.log("[AI Description] Raw response received:", replyText);

    // Parse the JSON output safely
    const parsedData = JSON.parse(replyText);

    return res.status(200).json(parsedData);

  } catch (error) {
    console.error("Error in AI description generation endpoint:", error);
    return res.status(500).json({ error: "Failed to generate AI description" });
  }
});

// Global 404 Route Handler - returns JSON instead of standard raw HTML "Cannot GET"
app.use((req: Request, res: Response, next: NextFunction) => {
  // Exclude root and health paths to avoid interfering with landing routes
  if (req.path === '/' || req.path === '/health') {
    return next();
  }
  return res.status(404).json({
    success: false,
    message: `Cannot ${req.method} ${req.url} - Endpoint not found on NookFinder-Server`
  });
});

// Health check
app.get('/health', (_req: Request, res: Response) => {
  res.status(200).json({ status: 'healthy', timestamp: new Date() });
});

// Root landing page
app.get('/', (_req: Request, res: Response) => {
  res.status(200).json({
    message: "Welcome to NookFinder API Server",
    status: "online",
    timestamp: new Date()
  });
});

// 1. Export the Express app instance (CRITICAL for Vercel Serverless mounting)
export default app;

// 2. Only run the MongoDB connection and app.listen() if we are in local development
if (process.env.NODE_ENV !== 'production' && !process.env.VERCEL) {
  const PORT = process.env.PORT || 5000;
  
  connectToMongoDB()
    .then(() => {
      const server = app.listen(Number(PORT), '0.0.0.0', () => {
        console.log(`[Local Dev Server] Running successfully on port ${PORT}`);
      });

      const gracefulShutdown = async () => {
        console.log('Shutting down. Closing database connections...');
        server.close(async () => {
          await disconnectFromMongoDB();
          process.exit(0);
        });
      };

      process.on('SIGINT', gracefulShutdown);
      process.on('SIGTERM', gracefulShutdown);
    })
    .catch((err) => {
      console.error("Local database connection failure:", err);
    });
}
