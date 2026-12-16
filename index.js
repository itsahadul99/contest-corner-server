const express = require('express');
require('dotenv').config()
const cors = require('cors')
const app = express()
const jwt = require('jsonwebtoken')
const { promisify } = require('util')
const { MongoClient, ServerApiVersion, ObjectId } = require('mongodb')
const stripe = require("stripe")(process.env.STRIPE_SK)
const port = process.env.PORT || 5000

// ---------------------------------------------------------------------------
// Small shared helpers (kept in one file intentionally)
// ---------------------------------------------------------------------------

// Wrap an async route handler so thrown errors go to the error middleware
// instead of leaving the request hanging.
const asyncHandler = fn => (req, res, next) =>
    Promise.resolve(fn(req, res, next)).catch(next)

// Build a 4xx/5xx error object carrying an HTTP status.
const httpError = (status, message) => {
    const err = new Error(message)
    err.status = status
    return err
}

// Convert a user-supplied id into a valid ObjectId (400 otherwise).
const toObjectId = (id, label = 'id') => {
    if (!ObjectId.isValid(id)) throw httpError(400, `Invalid ${label}`)
    return new ObjectId(id)
}

const verifyTokenAsync = promisify(jwt.verify)

// ---------------------------------------------------------------------------
// Contest lifecycle. `status` is the moderation state (Draft / Pending /
// Accepted / Rejected); `phase` is the derived, user-facing state. Closing at
// the deadline is derived, so it never depends on a cron job running.
//   draft -> review -> live -> closed -> completed        (rejected: edit => review)
//   cancelled: an admin/creator cancelled a live contest; every entry fee is refunded
// ---------------------------------------------------------------------------
const phaseOf = c => {
    if (!c) return 'unknown'
    if (c.status === 'Draft') return 'draft'
    if (c.status === 'Pending') return 'review'
    if (c.status === 'Rejected') return 'rejected'
    if (c.status === 'Cancelled') return 'cancelled'
    if (c.contestResult === 'Declared Winner') return 'completed'
    const d = c.deadline ? new Date(c.deadline) : null
    if (d && !isNaN(d.getTime()) && d.getTime() < Date.now()) return 'closed'
    return 'live'
}
const withPhase = c => (c ? { ...c, phase: phaseOf(c) } : c)
const PUBLIC_PHASES = ['live', 'closed', 'completed']

// ---------------------------------------------------------------------------
// Firebase ID-token verification. /jwt and /user used to trust whatever email
// the caller sent, so anyone could mint a token for any account (admin
// included). Now the caller must present a Firebase ID token and the email is
// taken from the verified token — verified against Google's public keys, no
// service account needed.
// ---------------------------------------------------------------------------
const FIREBASE_PROJECT_ID = process.env.FIREBASE_PROJECT_ID
let certCache = { certs: null, expires: 0 }
const getFirebaseCerts = async () => {
    if (certCache.certs && Date.now() < certCache.expires) return certCache.certs
    const res = await fetch('https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com')
    if (!res.ok) throw httpError(503, 'Could not reach the sign-in provider')
    const maxAge = /max-age=(\d+)/.exec(res.headers.get('cache-control') || '')?.[1]
    certCache = { certs: await res.json(), expires: Date.now() + (Number(maxAge) || 3600) * 1000 }
    return certCache.certs
}
const verifyFirebaseIdToken = async idToken => {
    if (!FIREBASE_PROJECT_ID) throw httpError(500, 'Server is missing FIREBASE_PROJECT_ID')
    if (typeof idToken !== 'string' || !idToken) throw httpError(401, 'Unauthorized access')
    const kid = jwt.decode(idToken, { complete: true })?.header?.kid
    const cert = kid ? (await getFirebaseCerts())[kid] : null
    if (!cert) throw httpError(401, 'Unauthorized access')
    let payload
    try {
        payload = jwt.verify(idToken, cert, {
            algorithms: ['RS256'],
            audience: FIREBASE_PROJECT_ID,
            issuer: `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`,
        })
    } catch (_) {
        throw httpError(401, 'Unauthorized access')
    }
    if (!payload?.email) throw httpError(401, 'Unauthorized access')
    return payload
}

// Escape user input before building a RegExp (prevents ReDoS / bad patterns).
const escapeRegex = str => String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

// Clean a list of user-supplied URLs: http(s) only, trimmed, de-duplicated, capped.
const cleanUrls = (value, { max = 3, httpsOnly = false } = {}) => {
    if (value === undefined || value === null) return []
    if (!Array.isArray(value)) throw httpError(400, 'Links must be a list')
    const out = []
    for (const raw of value) {
        const text = String(raw || '').trim()
        if (!text) continue
        let url
        try { url = new URL(text) } catch (_) { throw httpError(400, `"${text.slice(0, 40)}" is not a valid link`) }
        if (!(url.protocol === 'https:' || (!httpsOnly && url.protocol === 'http:'))) throw httpError(400, 'Links must start with https://')
        if (text.length > 400) throw httpError(400, 'A link is too long')
        if (!out.includes(url.toString())) out.push(url.toString())
    }
    if (out.length > max) throw httpError(400, `You can add at most ${max}`)
    return out
}

// middleware
const corsOptions = {
    origin: [
        'http://localhost:5173',
        'https://contest-corner.web.app',
        'https://contest-corner.firebaseapp.com',
        // Extra allowed origins (comma separated), e.g. a custom domain.
        ...(process.env.CLIENT_URLS || '').split(',').map(o => o.trim()).filter(Boolean),
    ],
    credentials: true,
    optionSuccessStatus: 200,
}
app.use(cors(corsOptions))
// Stripe signs the RAW body, so this route must be parsed before express.json().
app.use('/webhooks/stripe', express.raw({ type: 'application/json' }))
app.use(express.json())

// Routes are registered inside run() after the DB is reachable. On serverless
// (Vercel) a cold start can receive a request first, so hold requests until ready.
let ready = Promise.resolve()
app.use((req, res, next) => { ready.then(() => next(), next) })

const uri = `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@cluster0.ifklbg0.mongodb.net/?retryWrites=true&w=majority&appName=Cluster0`;

// Create a MongoClient with a MongoClientOptions object to set the Stable API version
const client = new MongoClient(uri, {
    serverApi: {
        version: ServerApiVersion.v1,
        strict: true,
        deprecationErrors: true,
    }
});

// Normalise a date-ish value (Date | ISO string) for comparisons.
const toDate = value => {
    const d = value instanceof Date ? value : new Date(value)
    return isNaN(d.getTime()) ? null : d
}

async function run() {
    try {
        const usersCollection = client.db('contestCornerDB').collection('users');
        const contestsCollection = client.db('contestCornerDB').collection('contests');
        const paymentsCollection = client.db('contestCornerDB').collection('payments')
        const taskSubmitsCollection = client.db('contestCornerDB').collection('taskSubmits')
        const savedCollection = client.db('contestCornerDB').collection('saved')
        const subscribersCollection = client.db('contestCornerDB').collection('subscribers')
        const payoutsCollection = client.db('contestCornerDB').collection('payouts')
        const notificationsCollection = client.db('contestCornerDB').collection('notifications')

        // In-app notifications. Best effort: a failure here must never break the
        // action that triggered it, so errors are swallowed (and logged).
        const notify = async (email, { type, title, body = '', link = '', key }) => {
            if (!email) return
            try {
                const doc = { email, type, title, body: String(body).slice(0, 300), link, read: false, createdAt: new Date() }
                if (key) doc.key = key
                await notificationsCollection.insertOne(doc)
            } catch (err) {
                if (err?.code !== 11000) console.error('notify failed:', err.message) // 11000 = already sent (key)
            }
        }
        const notifyMany = async (emails, payload) => {
            await Promise.all([...new Set(emails.filter(Boolean))].map(e => notify(e, payload)))
        }
        const notifyAdmins = async payload => {
            const admins = await usersCollection.find({ role: 'admin' }).project({ email: 1 }).toArray()
            await notifyMany(admins.map(a => a.email), payload)
        }

        // Index setup runs in the background (see end of run()). It used to be
        // awaited before routes were served, adding several DB round trips to every
        // serverless cold start.
        const ensureIndexes = async () => {
        // Each index in its own try so one failure cannot skip the others.
        try { await notificationsCollection.createIndex({ email: 1, createdAt: -1 }, { background: true }) } catch (_) { /* exists */ }
        // Reminders carry a `key` and fire once per user. Only keyed docs are
        // constrained (a sparse compound index would still index key-less docs).
        try { await notificationsCollection.dropIndex('email_1_key_1') } catch (_) { /* never created / already dropped */ }
        try {
            await notificationsCollection.createIndex(
                { email: 1, key: 1 },
                { name: 'email_key_unique', unique: true, partialFilterExpression: { key: { $exists: true } }, background: true }
            )
        } catch (_) { /* exists */ }
        // Auto-expire after 90 days.
        try { await notificationsCollection.createIndex({ createdAt: 1 }, { expireAfterSeconds: 60 * 60 * 24 * 90, background: true }) } catch (_) { /* exists */ }

        // Best-effort uniqueness so one user cannot register twice for a
        // contest. Ignored when the index already exists (old duplicate data).
        try {
            await paymentsCollection.createIndex({ participantEmail: 1, contestId: 1 }, { unique: true, background: true })
        } catch (_) { /* index already present or duplicates exist — runtime guard still applies */ }

        try {
            await taskSubmitsCollection.createIndex({ participantEmail: 1, contestId: 1 }, { unique: true, background: true })
        } catch (_) { /* old duplicate submissions exist — runtime upsert still prevents new ones */ }

        try {
            await payoutsCollection.createIndex({ contestId: 1 }, { unique: true, background: true })
        } catch (_) { /* already present */ }

        try {
            await savedCollection.createIndex({ email: 1, contestId: 1 }, { unique: true, background: true })
        } catch (_) { /* already present */ }
        // Query indexes: public endpoints and auth hit these on every request.
        const idx = (col, spec, opts = {}) => col.createIndex(spec, { background: true, ...opts }).catch(() => { /* exists / conflicting data */ })
        await Promise.all([
            idx(usersCollection, { email: 1 }),
            idx(contestsCollection, { status: 1, participation: -1 }),
            idx(contestsCollection, { status: 1, contestResult: 1 }),
            idx(contestsCollection, { creatorEmail: 1 }),
            idx(contestsCollection, { winnerEmail: 1 }),
            idx(paymentsCollection, { contestId: 1 }),
        ])
        }

        // -------------------------------------------------------------------
        // Auth middleware
        // -------------------------------------------------------------------

        // Requires a valid Bearer token; loads the matching user doc into
        // req.dbUser. Returns 401 for a missing/invalid-format token and 403
        // for an expired/tampered token.
        const verifyToken = asyncHandler(async (req, res, next) => {
            const header = req.headers.authorization || ''
            const token = header.startsWith('Bearer ') ? header.split(' ')[1] : null
            if (!token) return res.status(401).send({ message: 'Unauthorized access' })
            let decoded
            try {
                decoded = await verifyTokenAsync(token, process.env.ACCESS_TOKEN_SECRETS)
            } catch (err) {
                // Expired, malformed or tampered token.
                return res.status(401).send({ message: 'Unauthorized access' })
            }
            const dbUser = await usersCollection.findOne({ email: decoded?.email })
            if (!dbUser) return res.status(401).send({ message: 'Unauthorized access' })
            req.user = { email: dbUser.email, role: dbUser.role }
            req.dbUser = dbUser
            next()
        })

        // Blocks actions from users an admin has blocked.
        const assertActive = (req, res, next) => {
            if (req.dbUser?.status === 'blocked') {
                return res.status(403).send({ message: 'Your account has been blocked by admin' })
            }
            next()
        }

        const verifyAnyRole = (...roles) => (req, res, next) =>
            roles.includes(req.dbUser?.role) ? next() : res.status(403).send({ message: 'Forbidden access' })

        const verifyRole = role => (req, res, next) =>
            req.dbUser?.role === role ? next() : res.status(403).send({ message: 'Forbidden access' })

        // True when the request user is an admin OR matches the given email.
        const isSelfOrAdmin = (req, email) =>
            req.dbUser?.email === email || req.dbUser?.role === 'admin'

        // True when the request user can manage a contest (its creator, or admin).
        const canManageContest = (req, contest) =>
            req.dbUser?.role === 'admin' ||
            (req.dbUser?.role === 'creator' && contest?.creatorEmail === req.dbUser?.email)

        // -------------------------------------------------------------------
        // Authentication
        // -------------------------------------------------------------------

        app.post('/jwt', asyncHandler(async (req, res) => {
            const verified = await verifyFirebaseIdToken(req.body?.idToken)
            const token = jwt.sign({ email: verified.email }, process.env.ACCESS_TOKEN_SECRETS, { expiresIn: '2h' })
            res.send({ token })
        }))

        // -------------------------------------------------------------------
        // Users
        // -------------------------------------------------------------------

        // Create the user on first sign-in, or return the existing profile.
        app.put('/user', asyncHandler(async (req, res) => {
            const verified = await verifyFirebaseIdToken(req.body?.idToken)
            const user = { ...req.body, email: verified.email }
            const isExist = await usersCollection.findOne({ email: user.email })
            if (isExist) return res.send(isExist)
            const result = await usersCollection.updateOne(
                { email: user.email },
                {
                    $set: {
                        name: user.name || '',
                        img: user.img || '',
                        role: 'user',
                        status: 'unblocked',
                        timeStamp: Date.now(),
                    },
                },
                { upsert: true }
            )
            res.send(result)
        }))

        // Public-ish own profile lookup (self or admin).
        app.get('/user/:email', verifyToken, asyncHandler(async (req, res) => {
            const { email } = req.params
            if (!isSelfOrAdmin(req, email)) {
                return res.status(403).send({ message: 'Forbidden access' })
            }
            const result = await usersCollection.findOne({ email })
            res.send(result)
        }))

        // Self profile update (only the account owner may edit their profile).
        app.put('/user/update/:email', verifyToken, assertActive, asyncHandler(async (req, res) => {
            const { email } = req.params
            if (req.dbUser?.email !== email) {
                return res.status(403).send({ message: 'Forbidden access' })
            }
            const info = req.body || {}
            const result = await usersCollection.updateOne(
                { email },
                {
                    $set: {
                        address: info.address ?? '',
                        name: info.name ?? req.dbUser.name,
                        img: info.img_url || info.userImg || info.img || req.dbUser.img,
                    },
                }
            )
            res.send(result)
        }))

        // Anyone can apply to host contests; an admin approves (see PATCH above).
        app.post('/creator-request', verifyToken, assertActive, asyncHandler(async (req, res) => {
            if (req.dbUser.role !== 'user') throw httpError(400, 'Your account can already host contests')
            if (req.dbUser.creatorRequest?.status === 'pending') throw httpError(400, 'Your application is already pending')
            const note = String(req.body?.note || '').trim().slice(0, 500)
            await usersCollection.updateOne(
                { email: req.dbUser.email },
                { $set: { creatorRequest: { status: 'pending', note, requestedAt: new Date() } } }
            )
            await notifyAdmins({ type: 'creator_application', title: 'New creator application', body: `${req.dbUser.name || req.dbUser.email} wants to host contests`, link: '/dashboard/manageUser' })
            res.send({ status: 'pending' })
        }))

        // Admin declines an application (approval goes through the role patch).
        app.patch('/creator-request/:email/reject', verifyToken, verifyRole('admin'), asyncHandler(async (req, res) => {
            const result = await usersCollection.updateOne(
                { email: req.params.email, 'creatorRequest.status': 'pending' },
                { $set: { 'creatorRequest.status': 'rejected', 'creatorRequest.reviewedAt': new Date() } }
            )
            if (result.modifiedCount > 0) {
                await notify(req.params.email, { type: 'creator_declined', title: 'Creator application declined', body: 'You can apply again with more detail.', link: '/dashboard' })
            }
            res.send(result)
        }))

        // Role / status management (admin only).
        app.patch('/user/update/:email', verifyToken, verifyRole('admin'), asyncHandler(async (req, res) => {
            const { email } = req.params
            const body = req.body || {}
            const update = {}
            if (body.role !== undefined) {
                if (!['user', 'creator', 'admin'].includes(body.role)) throw httpError(400, 'Invalid role')
                update.role = body.role
            }
            if (body.status !== undefined) {
                if (!['blocked', 'unblocked'].includes(body.status)) throw httpError(400, 'Invalid status')
                update.status = body.status
            }
            if (!Object.keys(update).length) throw httpError(400, 'Nothing to update')
            // An admin cannot demote or block themselves (would lock the platform out).
            if (email === req.dbUser.email && (update.role && update.role !== 'admin' || update.status === 'blocked')) {
                throw httpError(400, 'You cannot demote or block your own account')
            }
            // Granting creator access settles any pending application.
            const doc = { $set: update }
            if (update.role === 'creator') doc.$set['creatorRequest.status'] = 'approved'
            const result = await usersCollection.updateOne({ email }, doc)
            if (update.role === 'creator' && result.modifiedCount > 0) {
                await notify(email, { type: 'creator_approved', title: 'You can now host contests', body: 'Your creator application was approved.', link: '/dashboard/addContest' })
            }
            res.send(result)
        }))

        // Delete a user (admin only).
        app.delete('/user/delete/:id', verifyToken, verifyRole('admin'), asyncHandler(async (req, res) => {
            const result = await usersCollection.deleteOne({ _id: toObjectId(req.params.id, 'user id') })
            res.send(result)
        }))

        // All users (admin only).
        app.get('/users', verifyToken, verifyRole('admin'), asyncHandler(async (req, res) => {
            const result = await usersCollection.find().sort({ timeStamp: -1 }).toArray()
            res.send(result)
        }))

        // Personal win statistics (self or admin). Attempts = paid registrations,
        // wins = contests where the user was declared winner.
        app.get('/userWin/:email', verifyToken, asyncHandler(async (req, res) => {
            const { email } = req.params
            if (!isSelfOrAdmin(req, email)) {
                return res.status(403).send({ message: 'Forbidden access' })
            }
            const attemptedCount = await paymentsCollection.countDocuments({ participantEmail: email, status: 'Success' })
            const completedCount = await contestsCollection.countDocuments({ winnerEmail: email })
            res.send({ attemptedCount, completedCount })
        }))

        // -------------------------------------------------------------------
        // Contests (public browsing)
        // -------------------------------------------------------------------

        // Public, read-mostly data: let Vercel's edge cache serve it briefly.
        const edgeCache = (seconds = 30) => (req, res, next) => {
            res.set('Cache-Control', `public, s-maxage=${seconds}, stale-while-revalidate=300`)
            next()
        }

        // Public contest listing: only Accepted contests, paginated by tag search.
        app.get('/contests', edgeCache(), asyncHandler(async (req, res) => {
            const value = req.query.value || ''
            const page = Math.max(parseInt(req.query.page) || 0, 0)
            const size = Math.min(Math.max(parseInt(req.query.size) || 9, 1), 50)
            const filter = { status: 'Accepted' }
            if (value) filter.tags = { $regex: new RegExp(escapeRegex(value), 'i') }
            if (req.query.q) filter.contestName = { $regex: new RegExp(escapeRegex(String(req.query.q)), 'i') }
            if (req.query.fee === 'free') filter.entryFee = { $lte: 0 }
            if (req.query.fee === 'paid') filter.entryFee = { $gt: 0 }
            // open = deadline still in the future and no winner declared yet
            if (req.query.open === 'true') {
                filter.deadline = { $gt: new Date().toISOString() }
                filter.contestResult = { $ne: 'Declared Winner' }
            }
            const sorts = {
                newest: { _id: -1 },
                popular: { participation: -1, _id: -1 },
                prize: { prize: -1, _id: -1 },
                deadline: { deadline: 1, _id: -1 },
            }
            const sort = sorts[req.query.sort] || sorts.newest
            const [data, totalCount] = await Promise.all([
                contestsCollection.find(filter).sort(sort).skip(page * size).limit(size).toArray(),
                contestsCollection.countDocuments(filter),
            ])
            res.send({ data: data.map(withPhase), totalCount })
        }))

        // Tag search used by the homepage hero. Returns accepted matches only.
        app.get('/contests/search', asyncHandler(async (req, res) => {
            const value = req.query.value || ''
            const filter = { status: 'Accepted' }
            if (value) filter.tags = { $regex: new RegExp(escapeRegex(value), 'i') }
            const data = await contestsCollection.find(filter).sort({ participation: -1 }).limit(30).toArray()
            res.send(data)
        }))

        // All contests regardless of status (admin contest management only).
        app.get('/contests/all', verifyToken, verifyRole('admin'), asyncHandler(async (req, res) => {
            const result = await contestsCollection.find().sort({ _id: -1 }).toArray()
            res.send(result.map(withPhase))
        }))

        // Most-participated accepted contests for the public homepage.
        app.get('/popularContests', edgeCache(), asyncHandler(async (req, res) => {
            const result = await contestsCollection
                .find({ status: 'Accepted' })
                .sort({ participation: -1 })
                .limit(12)
                .toArray()
            res.send(result)
        }))

        // Single public contest (details page).
        app.get('/contestDetails/:id', asyncHandler(async (req, res) => {
            const result = await contestsCollection.findOne({ _id: toObjectId(req.params.id, 'contest id') })
            // Drafts, contests under review and rejected ones are not public.
            if (!result || !PUBLIC_PHASES.includes(phaseOf(result))) return res.status(404).send({ message: 'Contest not found' })
            res.send(withPhase(result))
        }))

        // Public metadata used by the payment page loader.
        app.get('/payment/:id', asyncHandler(async (req, res) => {
            const result = await contestsCollection.findOne({ _id: toObjectId(req.params.id, 'contest id') })
            if (!result || !PUBLIC_PHASES.includes(phaseOf(result))) return res.status(404).send({ message: 'Contest not found' })
            res.send(withPhase(result))
        }))

        // Latest declared winner (public homepage).
        app.get('/latestWinner', edgeCache(), asyncHandler(async (req, res) => {
            const result = await contestsCollection
                .find({ status: 'Accepted', contestResult: 'Declared Winner' })
                .sort({ _id: -1 })
                .limit(1)
                .toArray()
            res.send(result)
        }))

        // Top creators by total participation (public homepage). Grouped per
        // creator so a creator with several accepted contests appears once.
        app.get('/topCreators', edgeCache(), asyncHandler(async (req, res) => {
            const result = await contestsCollection
                .aggregate([
                    { $match: { status: 'Accepted', participation: { $gt: 0 } } },
                    {
                        $group: {
                            _id: '$creatorEmail',
                            creatorName: { $first: '$creatorName' },
                            creatorImg: { $first: '$creatorImg' },
                            participation: { $sum: '$participation' },
                        },
                    },
                    { $sort: { participation: -1 } },
                    { $limit: 4 },
                ])
                .toArray()
            res.send(result)
        }))

        // Public leaderboard grouped by winner email.
        app.get('/leaderBoard', edgeCache(), asyncHandler(async (req, res) => {
            const result = await contestsCollection.aggregate([
                { $match: { status: 'Accepted', contestResult: 'Declared Winner' } },
                { $group: { _id: '$winnerEmail', winCount: { $sum: 1 } } },
                {
                    $lookup: {
                        from: 'users',
                        localField: '_id',
                        foreignField: 'email',
                        as: 'userDetails',
                    },
                },
                { $unwind: '$userDetails' },
                {
                    $project: {
                        _id: 0,
                        name: '$userDetails.name',
                        email: '$_id',
                        winCount: 1,
                    },
                },
                { $sort: { winCount: -1 } },
            ]).toArray()
            res.send(result)
        }))

        // -------------------------------------------------------------------
        // Creator contest management
        // -------------------------------------------------------------------

        // Create a contest (creator, not blocked). Creator identity is taken
        // from the token, never from the request body.
        app.post('/addContest', verifyToken, assertActive, verifyAnyRole('creator', 'admin'), asyncHandler(async (req, res) => {
            const contestData = req.body
            const entryFee = Number(contestData?.entryFee) || 0
            const prize = Number(contestData?.prize) || 0
            const deadline = toDate(contestData?.deadline)
            if (!contestData?.contestName?.trim()) throw httpError(400, 'Contest name is required')
            if (prize <= 0) throw httpError(400, 'Prize must be greater than 0')
            if (deadline && deadline.getTime() <= Date.now()) throw httpError(400, 'Deadline must be in the future')
            if (!contestData.draft && !deadline) throw httpError(400, 'A deadline is required')

            const doc = {
                contestName: contestData.contestName.trim(),
                tags: contestData.tags || '',
                prize,
                entryFee,
                img: contestData.img || '',
                description: contestData.description || '',
                deadline: deadline ? deadline.toISOString() : null,
                taskSubmited: contestData.taskSubmited || '',
                creatorEmail: req.dbUser.email,
                creatorImg: req.dbUser.img || contestData.creatorImg || '',
                creatorName: req.dbUser.name || contestData.creatorName || '',
                participation: 0,
                // Admin-created contests skip the review queue.
                status: contestData.draft ? 'Draft' : req.dbUser.role === 'admin' ? 'Accepted' : 'Pending',
                timeStamp: Date.now(),
            }
            const result = await contestsCollection.insertOne(doc)
            if (doc.status === 'Pending') {
                await notifyAdmins({ type: 'review_needed', title: 'A contest is waiting for review', body: doc.contestName, link: '/dashboard/manageContest' })
            }
            res.send(result)
        }))

        // Load one contest for editing (creator owner, or admin).
        app.get('/editContest/:id', verifyToken, asyncHandler(async (req, res) => {
            const contest = await contestsCollection.findOne({ _id: toObjectId(req.params.id, 'contest id') })
            if (!contest) return res.status(404).send({ message: 'Contest not found' })
            if (!canManageContest(req, contest)) {
                return res.status(403).send({ message: 'Forbidden access' })
            }
            res.send(withPhase(contest))
        }))

        // My created contests (creator, self only).
        app.get('/myContest/:email', verifyToken, asyncHandler(async (req, res) => {
            const { email } = req.params
            if (!isSelfOrAdmin(req, email)) {
                return res.status(403).send({ message: 'Forbidden access' })
            }
            const query = { creatorEmail: email }
            const result = await contestsCollection.find(query).sort({ _id: -1 }).toArray()
            res.send(result.map(withPhase))
        }))

        // Update a contest — admin (approve/reject/comment) OR the owning
        // creator (edit contest content). Only admins may change status.
        app.patch('/contests/update/:id', verifyToken, assertActive, asyncHandler(async (req, res) => {
            const contest = await contestsCollection.findOne({ _id: toObjectId(req.params.id, 'contest id') })
            if (!contest) return res.status(404).send({ message: 'Contest not found' })
            if (!canManageContest(req, contest)) {
                return res.status(403).send({ message: 'Forbidden access' })
            }
            const isAdmin = req.dbUser?.role === 'admin'
            const phase = phaseOf(contest)
            if (phase === 'cancelled') throw httpError(400, 'A cancelled contest cannot be changed')
            const body = { ...req.body }
            const unset = {}
            const submitForReview = body.submitForReview === true
            // Protect fields that must never be written through this endpoint.
            for (const k of ['_id', 'participation', 'creatorEmail', 'creatorName', 'creatorImg', 'submitForReview',
                'reviewedAt', 'reviewedBy', 'contestResult', 'winnerEmail', 'winnerName', 'winnerImg', 'winnerSubId', 'declaredAt', 'phase']) delete body[k]

            // ---- Moderation (admin only): Accepted / Rejected, with a reason ----
            if (body.status !== undefined) {
                if (!isAdmin) delete body.status // creators cannot self-approve
                else {
                    if (!['Accepted', 'Rejected'].includes(body.status)) throw httpError(400, 'Invalid status')
                    if (phase === 'draft') throw httpError(400, 'Drafts have not been submitted for review')
                    if (body.status === 'Rejected') {
                        const reason = String(body.rejectionReason || '').trim()
                        if (reason.length < 10) throw httpError(400, 'Please give the creator a reason (at least 10 characters)')
                        if ((contest.participation || 0) > 0) throw httpError(400, 'This contest already has entries, so it cannot be rejected')
                        body.rejectionReason = reason.slice(0, 500)
                    } else {
                        unset.rejectionReason = ''
                    }
                    body.reviewedAt = new Date()
                    body.reviewedBy = req.dbUser.email
                }
            } else {
                delete body.rejectionReason
            }

            // ---- Content edits ----
            const touchesContent = ['contestName', 'tags', 'prize', 'entryFee', 'img', 'description', 'deadline', 'taskSubmited'].some(k => body[k] !== undefined)
            if (touchesContent && ['closed', 'completed'].includes(phase)) {
                throw httpError(400, 'A closed contest can no longer be edited')
            }
            if (body.contestName !== undefined && !String(body.contestName).trim()) throw httpError(400, 'Contest name is required')
            if (body.prize !== undefined) {
                body.prize = Number(body.prize)
                if (!(body.prize > 0)) throw httpError(400, 'Prize must be greater than 0')
            }
            if (body.entryFee !== undefined) {
                body.entryFee = Number(body.entryFee)
                if (!(body.entryFee >= 0)) throw httpError(400, 'Entry fee cannot be negative')
            }
            if (body.deadline !== undefined) {
                const deadline = toDate(body.deadline)
                if (!deadline) throw httpError(400, 'Invalid deadline')
                if (deadline.getTime() <= Date.now()) throw httpError(400, 'Deadline must be in the future')
                body.deadline = deadline.toISOString()
            }
            // Once people have paid in, the terms they agreed to are locked:
            // prize and fee cannot change, and the deadline can only move later.
            if ((contest.participation || 0) > 0) {
                if (body.prize !== undefined && body.prize !== Number(contest.prize)) throw httpError(400, 'The prize cannot change after people have entered')
                if (body.entryFee !== undefined && body.entryFee !== Number(contest.entryFee)) throw httpError(400, 'The entry fee cannot change after people have entered')
                if (body.deadline && contest.deadline && new Date(body.deadline) < new Date(contest.deadline)) {
                    throw httpError(400, 'The deadline can only be extended once people have entered')
                }
            }

            // ---- Review workflow for the owner ----
            // Submitting a draft, or editing a rejected contest, sends it back to review.
            if (!isAdmin || contest.creatorEmail === req.dbUser.email) {
                if (submitForReview && phase === 'draft') {
                    if (!contest.deadline && !body.deadline) throw httpError(400, 'Add a deadline before submitting for review')
                    body.status = 'Pending'
                } else if (phase === 'rejected' && touchesContent) {
                    body.status = 'Pending'
                    unset.rejectionReason = ''
                }
            }

            const update = {}
            if (Object.keys(body).length) update.$set = body
            if (Object.keys(unset).length) update.$unset = unset
            if (!Object.keys(update).length) throw httpError(400, 'Nothing to update')
            const result = await contestsCollection.updateOne({ _id: contest._id }, update)
            const cid = String(contest._id)
            if (isAdmin && body.status === 'Accepted' && contest.creatorEmail !== req.dbUser.email) {
                await notify(contest.creatorEmail, { type: 'contest_approved', title: 'Your contest is live', body: contest.contestName, link: `/contestDetails/${cid}` })
            } else if (isAdmin && body.status === 'Rejected' && contest.creatorEmail !== req.dbUser.email) {
                await notify(contest.creatorEmail, { type: 'contest_rejected', title: 'Your contest was rejected', body: body.rejectionReason, link: `/dashboard/editContest/${cid}` })
            } else if (body.status === 'Pending') {
                await notifyAdmins({ type: 'review_needed', title: 'A contest is waiting for review', body: contest.contestName, link: '/dashboard/manageContest' })
            }
            res.send(result)
        }))

        // Delete a contest — admin OR the owning creator.
        app.delete('/contests/delete/:id', verifyToken, asyncHandler(async (req, res) => {
            const contest = await contestsCollection.findOne({ _id: toObjectId(req.params.id, 'contest id') })
            if (!contest) return res.status(404).send({ message: 'Contest not found' })
            if (!canManageContest(req, contest)) {
                return res.status(403).send({ message: 'Forbidden access' })
            }
            const entries = await paymentsCollection.countDocuments({ contestId: String(contest._id) })
            if (entries > 0 || (contest.participation || 0) > 0) {
                throw httpError(400, 'This contest has entries and cannot be deleted')
            }
            const result = await contestsCollection.deleteOne({ _id: contest._id })
            res.send(result)
        }))

        // -------------------------------------------------------------------
        // Task submissions
        // -------------------------------------------------------------------

        // Submissions for the requesting creator's contests (or all, for admin).
        app.get('/submittedTask', verifyToken, asyncHandler(async (req, res) => {
            if (req.dbUser?.role === 'admin') {
                const result = await taskSubmitsCollection.find().sort({ _id: -1 }).toArray()
                return res.send(result)
            }
            if (req.dbUser?.role === 'creator') {
                const myContests = await contestsCollection
                    .find({ creatorEmail: req.dbUser.email })
                    .project({ _id: 1 })
                    .toArray()
                const ids = myContests.map(c => String(c._id))
                if (ids.length === 0) return res.send([])
                const result = await taskSubmitsCollection.find({ contestId: { $in: ids } }).sort({ _id: -1 }).toArray()
                return res.send(result)
            }
            res.send([])
        }))

        // A participant submits their task answer for a contest they joined.
        app.post('/submittedTask', verifyToken, assertActive, asyncHandler(async (req, res) => {
            const { contestId, answer } = req.body || {}
            if (!contestId) throw httpError(400, 'Contest id is required')
            if (!answer?.trim()) throw httpError(400, 'Answer is required')

            const contest = await contestsCollection.findOne({ _id: toObjectId(contestId, 'contest id') })
            if (!contest) return res.status(404).send({ message: 'Contest not found' })
            if (contest.status !== 'Accepted') throw httpError(400, 'This contest is not open for submission')
            if (contest.contestResult === 'Declared Winner') throw httpError(400, 'Winner already declared')
            const deadline = toDate(contest.deadline)
            if (deadline && deadline.getTime() < Date.now()) throw httpError(400, 'Submission deadline has passed')

            // Only users who actually paid to join may submit.
            const payment = await paymentsCollection.findOne({
                participantEmail: req.dbUser.email,
                contestId: String(contestId),
                status: 'Success',
            })
            if (!payment) throw httpError(403, 'You must join this contest before submitting')

            const text = String(answer).trim().slice(0, 2000)
            const links = cleanUrls(req.body.links, { max: 3 })
            const images = cleanUrls(req.body.images, { max: 3, httpsOnly: true })
            const now = new Date()
            const key = { participantEmail: req.dbUser.email, contestId: String(contestId) }

            const save = async () => {
                const existing = await taskSubmitsCollection.findOne(key)
                if (existing) {
                    await taskSubmitsCollection.updateOne(
                        { _id: existing._id },
                        { $set: { answer: text, links, images, updatedAt: now }, $inc: { revision: 1 } }
                    )
                    return { saved: true, updated: true, id: existing._id }
                }
                const result = await taskSubmitsCollection.insertOne({
                    ...key,
                    answer: text,
                    links,
                    images,
                    participantName: req.dbUser.name || '',
                    participantImg: req.dbUser.img || '',
                    contestName: contest.contestName,
                    prize: contest.prize,
                    submittedAt: now,
                    updatedAt: now,
                    revision: 1,
                })
                await notify(contest.creatorEmail, { type: 'new_submission', title: 'New submission', body: `${req.dbUser.name || req.dbUser.email} submitted to ${contest.contestName}`, link: `/dashboard/contestSubmitDetails/${contest._id}` })
                return { saved: true, updated: false, id: result.insertedId }
            }
            try {
                res.send(await save())
            } catch (error) {
                // Two quick submits can race past the findOne; the unique index catches it.
                if (error?.code === 11000) return res.send(await save())
                throw error
            }
        }))

        // Creator/admin feedback + shortlist on one submission.
        app.patch('/submissions/:id/review', verifyToken, assertActive, asyncHandler(async (req, res) => {
            const submission = await taskSubmitsCollection.findOne({ _id: toObjectId(req.params.id, 'submission id') })
            if (!submission) return res.status(404).send({ message: 'Submission not found' })
            const contest = await contestsCollection.findOne({ _id: new ObjectId(submission.contestId) })
            if (!contest || !canManageContest(req, contest)) return res.status(403).send({ message: 'Forbidden access' })
            const update = {}
            if (req.body?.feedback !== undefined) update.feedback = String(req.body.feedback).trim().slice(0, 500)
            if (req.body?.shortlisted !== undefined) update.shortlisted = !!req.body.shortlisted
            if (!Object.keys(update).length) throw httpError(400, 'Nothing to update')
            update.reviewedAt = new Date()
            await taskSubmitsCollection.updateOne({ _id: submission._id }, { $set: update })
            if (update.feedback && update.feedback !== (submission.feedback || '')) {
                await notify(submission.participantEmail, { type: 'feedback', title: 'You got feedback', body: `${contest.contestName}: ${update.feedback}`, link: '/dashboard/myContest' })
            }
            if (update.shortlisted === true && !submission.shortlisted) {
                await notify(submission.participantEmail, { type: 'shortlisted', title: 'You were shortlisted', body: contest.contestName, link: '/dashboard/myContest' })
            }
            res.send({ saved: true })
        }))

        // Submissions + contest for one contest (creator owner, or admin).
        app.get('/contestSubmitDetails/:id', verifyToken, asyncHandler(async (req, res) => {
            const contest = await contestsCollection.findOne({ _id: toObjectId(req.params.id, 'contest id') })
            if (!contest) return res.status(404).send({ message: 'Contest not found' })
            if (!canManageContest(req, contest)) {
                return res.status(403).send({ message: 'Forbidden access' })
            }
            const submissions = await taskSubmitsCollection
                .find({ contestId: String(req.params.id) })
                .sort({ _id: -1 })
                .toArray()
            res.send({ contest, submissions })
        }))

        // Declare the winner for a contest (creator owner, or admin). Marks the
        // single winning submission and the contest; other submissions are left
        // untouched. Only one winner per contest.
        app.patch('/declareWin', verifyToken, assertActive, asyncHandler(async (req, res) => {
            const id = req.query.id
            if (!id) throw httpError(400, 'Contest id is required')
            const { submissionId } = req.body || {}
            if (!submissionId) throw httpError(400, 'Choose a submission to declare the winner')

            const contest = await contestsCollection.findOne({ _id: toObjectId(id, 'contest id') })
            if (!contest) return res.status(404).send({ message: 'Contest not found' })
            if (!canManageContest(req, contest)) {
                return res.status(403).send({ message: 'Forbidden access' })
            }
            if (contest.contestResult === 'Declared Winner') {
                throw httpError(400, 'A winner has already been declared for this contest')
            }
            if (contest.status !== 'Accepted') throw httpError(400, 'Only a live contest can have a winner')
            if (phaseOf(contest) !== 'closed') throw httpError(400, 'You can declare a winner once the deadline has passed')

            const winningSub = await taskSubmitsCollection.findOne({
                _id: toObjectId(submissionId, 'submission id'),
                contestId: String(id),
            })
            if (!winningSub) return res.status(404).send({ message: 'Submission not found' })

            // The winner is whoever made the chosen submission — never taken from the request.
            const winnerEmail = winningSub.participantEmail
            const winnerName = winningSub.participantName
            const winnerImg = winningSub.participantImg || ''
            const declaredAt = new Date()
            await taskSubmitsCollection.updateOne(
                { _id: winningSub._id },
                { $set: { contestResult: 'Declared Winner', winnerEmail, winnerName, winnerImg, declaredAt } }
            )
            const result = await contestsCollection.updateOne(
                { _id: contest._id },
                {
                    $set: {
                        contestResult: 'Declared Winner',
                        winnerEmail,
                        winnerName,
                        winnerImg,
                        winnerSubId: String(submissionId),
                        declaredAt,
                    },
                }
            )
            const entrants = await paymentsCollection.find({ contestId: String(contest._id), status: 'Success' }).project({ participantEmail: 1 }).toArray()
            await notify(winnerEmail, { type: 'won', title: 'You won!', body: `${contest.contestName}: prize ${Number(contest.prize) || 0} USD`, link: '/dashboard/myWinningContest' })
            await notifyMany(entrants.map(p => p.participantEmail).filter(e => e !== winnerEmail), {
                type: 'winner_declared', title: 'Winner announced', body: `${winnerName || 'Someone'} won ${contest.contestName}`, link: '/dashboard/myContest',
            })
            await payoutsCollection.updateOne(
                { contestId: String(contest._id) },
                {
                    $setOnInsert: {
                        contestId: String(contest._id),
                        contestName: contest.contestName,
                        creatorEmail: contest.creatorEmail,
                        winnerEmail,
                        winnerName,
                        amount: Number(contest.prize) || 0,
                        status: 'pending',
                        createdAt: new Date(),
                    },
                },
                { upsert: true }
            )
            res.send(result)
        }))

        // Contests the current user has won (self or admin).
        app.get('/winningContest', verifyToken, asyncHandler(async (req, res) => {
            const email = req.query.email
            if (!email) throw httpError(400, 'Email is required')
            if (!isSelfOrAdmin(req, email)) {
                return res.status(403).send({ message: 'Forbidden access' })
            }
            const result = await contestsCollection.find({ winnerEmail: email }).sort({ _id: -1 }).toArray()
            const payouts = await payoutsCollection.find({ contestId: { $in: result.map(c => String(c._id)) } }).toArray()
            const byContest = new Map(payouts.map(p => [p.contestId, p]))
            res.send(result.map(c => ({
                ...c,
                payout: byContest.get(String(c._id))
                    ? { status: byContest.get(String(c._id)).status, paidAt: byContest.get(String(c._id)).paidAt, reference: byContest.get(String(c._id)).reference }
                    : { status: 'pending' },
            })))
        }))

        // -------------------------------------------------------------------
        // Payments
        // -------------------------------------------------------------------
        // Payments: entries, webhooks, refunds, payouts
        // -------------------------------------------------------------------

        const newReceiptNo = () => {
            const d = new Date().toISOString().slice(0, 10).replace(/-/g, '')
            return `CC-${d}-${Math.random().toString(36).slice(2, 8).toUpperCase()}`
        }

        const canEnter = contest =>
            contest && contest.status === 'Accepted' && phaseOf(contest) === 'live'

        // Idempotent: the browser callback (/payments) and the Stripe webhook
        // both call this, and whichever arrives second is a no-op. A paid entry
        // therefore still registers if the user closes the tab after paying.
        const registerEntry = async ({ contest, email, name, transactionId, entryFee }) => {
            const existing = await paymentsCollection.findOne({
                participantEmail: email, contestId: String(contest._id),
            })
            if (existing) return { created: false, payment: existing }
            const doc = {
                participantEmail: email,
                participantName: name || '',
                prize: contest.prize,
                entryFee,
                transactionId,
                receiptNo: newReceiptNo(),
                date: new Date(),
                contestId: String(contest._id),
                contestName: contest.contestName,
                task: contest.taskSubmited,
                status: 'Success',
            }
            try {
                const result = await paymentsCollection.insertOne(doc)
                await contestsCollection.updateOne({ _id: contest._id }, { $inc: { participation: 1 } })
                await notify(contest.creatorEmail, { type: 'new_entry', title: 'New entry', body: `${name || email} joined ${contest.contestName}`, link: `/dashboard/contestSubmitDetails/${contest._id}` })
                return { created: true, payment: { ...doc, _id: result.insertedId } }
            } catch (error) {
                if (error?.code === 11000) {
                    const again = await paymentsCollection.findOne({ participantEmail: email, contestId: String(contest._id) })
                    return { created: false, payment: again }
                }
                throw error
            }
        }

        // Refund one entry through Stripe (free entries just get marked).
        const refundEntry = async (payment, reason) => {
            if (payment.status === 'Refunded') return { ok: true }
            try {
                if (String(payment.transactionId || '').startsWith('pi_') && Number(payment.entryFee) > 0) {
                    await stripe.refunds.create({ payment_intent: payment.transactionId }, { idempotencyKey: `refund-${payment._id}` })
                }
                await paymentsCollection.updateOne(
                    { _id: payment._id },
                    { $set: { status: 'Refunded', refundedAt: new Date(), refundReason: reason }, $unset: { refundError: '' } }
                )
                return { ok: true }
            } catch (err) {
                await paymentsCollection.updateOne({ _id: payment._id }, { $set: { refundError: String(err.message || err).slice(0, 200) } })
                return { ok: false, error: err.message }
            }
        }

        // Stripe -> us. Verified with the endpoint signing secret; unsigned
        // or tampered calls are rejected.
        app.post('/webhooks/stripe', asyncHandler(async (req, res) => {
            const secret = process.env.STRIPE_WEBHOOK_SECRET
            if (!secret) return res.status(503).send({ message: 'Webhook is not configured' })
            let event
            try {
                event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], secret)
            } catch (err) {
                return res.status(400).send({ message: 'Invalid signature' })
            }

            if (event.type === 'payment_intent.succeeded') {
                const pi = event.data.object
                const { contestId, email } = pi.metadata || {}
                if (contestId && email && ObjectId.isValid(contestId)) {
                    const [contest, user] = await Promise.all([
                        contestsCollection.findOne({ _id: new ObjectId(contestId) }),
                        usersCollection.findOne({ email }),
                    ])
                    if (contest && user) {
                        const paid = Number(pi.amount_received ?? pi.amount) / 100
                        if (canEnter(contest) || (await paymentsCollection.findOne({ participantEmail: email, contestId }))) {
                            await registerEntry({ contest, email, name: user.name, transactionId: pi.id, entryFee: paid })
                        } else {
                            // Paid, but the contest closed / was cancelled in the meantime: give the money back.
                            await stripe.refunds.create({ payment_intent: pi.id }, { idempotencyKey: `late-${pi.id}` })
                        }
                    }
                }
            }

            if (event.type === 'charge.refunded') {
                const charge = event.data.object
                if (charge.payment_intent) {
                    await paymentsCollection.updateOne(
                        { transactionId: charge.payment_intent, status: 'Success' },
                        { $set: { status: 'Refunded', refundedAt: new Date(), refundReason: 'Refunded in Stripe' } }
                    )
                }
            }
            res.send({ received: true })
        }))

        // Cancel a live contest: refund every entry, then mark it cancelled.
        // Safe to call again to retry refunds that failed the first time.
        app.post('/contests/:id/cancel', verifyToken, assertActive, asyncHandler(async (req, res) => {
            const contest = await contestsCollection.findOne({ _id: toObjectId(req.params.id, 'contest id') })
            if (!contest) return res.status(404).send({ message: 'Contest not found' })
            if (!canManageContest(req, contest)) return res.status(403).send({ message: 'Forbidden access' })
            const phase = phaseOf(contest)
            if (!['live', 'closed', 'cancelled'].includes(phase)) throw httpError(400, 'Only a live or closed contest can be cancelled')
            const reason = String(req.body?.reason || contest.cancelReason || '').trim()
            if (reason.length < 10) throw httpError(400, 'Please give a reason (at least 10 characters)')

            if (phase !== 'cancelled') {
                await contestsCollection.updateOne(
                    { _id: contest._id },
                    { $set: { status: 'Cancelled', cancelReason: reason.slice(0, 500), cancelledAt: new Date(), cancelledBy: req.dbUser.email } }
                )
            }
            const payments = await paymentsCollection.find({ contestId: String(contest._id), status: 'Success' }).toArray()
            let refunded = 0
            const failed = []
            for (const p of payments) {
                const r = await refundEntry(p, 'Contest cancelled')
                if (r.ok) {
                    refunded++
                    await notify(p.participantEmail, { type: 'refund', title: 'Contest cancelled, you were refunded', body: contest.contestName, link: '/dashboard/payments' })
                }
                else failed.push({ email: p.participantEmail, error: r.error })
            }
            if (phase !== 'cancelled' && contest.creatorEmail !== req.dbUser.email) {
                await notify(contest.creatorEmail, { type: 'contest_cancelled', title: 'Your contest was cancelled', body: `${contest.contestName}: ${reason.slice(0, 200)}`, link: '/dashboard/myCreated' })
            }
            res.send({ cancelled: true, refunded, failed })
        }))

        // Admin: refund a single entry.
        app.post('/payments/:id/refund', verifyToken, verifyRole('admin'), asyncHandler(async (req, res) => {
            const payment = await paymentsCollection.findOne({ _id: toObjectId(req.params.id, 'payment id') })
            if (!payment) return res.status(404).send({ message: 'Payment not found' })
            if (payment.status !== 'Success') throw httpError(400, 'Only a successful payment can be refunded')
            const contest = await contestsCollection.findOne({ _id: new ObjectId(payment.contestId) })
            if (contest?.winnerEmail === payment.participantEmail) throw httpError(400, 'The winner\'s entry cannot be refunded')
            const r = await refundEntry(payment, String(req.body?.reason || 'Refunded by admin').slice(0, 200))
            if (!r.ok) throw httpError(502, `Stripe could not refund: ${r.error}`)
            await notify(payment.participantEmail, { type: 'refund', title: 'You were refunded', body: payment.contestName, link: '/dashboard/payments' })
            res.send({ refunded: true })
        }))

        // Winner payouts. The platform pays prizes outside Stripe, so each win
        // gets a record an admin marks as paid (with a reference) once sent.
        app.get('/payouts', verifyToken, verifyRole('admin'), asyncHandler(async (req, res) => {
            const filter = ['pending', 'paid'].includes(req.query.status) ? { status: req.query.status } : {}
            res.send(await payoutsCollection.find(filter).sort({ createdAt: -1 }).toArray())
        }))

        app.patch('/payouts/:id/paid', verifyToken, verifyRole('admin'), asyncHandler(async (req, res) => {
            const reference = String(req.body?.reference || '').trim()
            if (reference.length < 3) throw httpError(400, 'Add a payment reference (at least 3 characters)')
            const pending = await payoutsCollection.findOne({ _id: toObjectId(req.params.id, 'payout id'), status: 'pending' })
            const result = await payoutsCollection.updateOne(
                { _id: toObjectId(req.params.id, 'payout id'), status: 'pending' },
                { $set: { status: 'paid', reference: reference.slice(0, 100), paidAt: new Date(), paidBy: req.dbUser.email } }
            )
            if (!result.matchedCount) throw httpError(404, 'Pending payout not found')
            await notify(pending.winnerEmail, { type: 'payout_paid', title: 'Your prize was paid', body: `${pending.contestName}: reference ${reference.slice(0, 100)}`, link: '/dashboard/myWinningContest' })
            res.send(result)
        }))


        // -------------------------------------------------------------------

        // Create a Stripe PaymentIntent (or a free-join marker) for entering a
        // contest. The amount is ALWAYS derived from the contest's stored entry
        // fee on the server, never from the client.
        app.post('/create-payment-intent', verifyToken, assertActive, asyncHandler(async (req, res) => {
            const { contestId } = req.body || {}
            if (!contestId) throw httpError(400, 'Contest id is required')

            const contest = await contestsCollection.findOne({ _id: toObjectId(contestId, 'contest id') })
            if (!contest) return res.status(404).send({ message: 'Contest not found' })
            if (contest.creatorEmail === req.dbUser.email) throw httpError(400, 'You cannot enter a contest you created')
            if (!canEnter(contest)) throw httpError(400, 'This contest is not open for entry')

            const alreadyRegistered = await paymentsCollection.findOne({
                participantEmail: req.dbUser.email,
                contestId: String(contestId),
                status: 'Success',
            })
            if (alreadyRegistered) {
                return res.status(409).send({ message: 'You are already registered for this contest' })
            }

            const entryFee = Number(contest.entryFee) || 0
            if (entryFee <= 0) {
                return res.send({ free: true, contestId: String(contestId) })
            }
            if (Math.round(entryFee * 100) < 50) throw httpError(400, 'Entry fee is too small to process')

            const paymentIntent = await stripe.paymentIntents.create({
                amount: Math.round(entryFee * 100),
                currency: 'usd',
                automatic_payment_methods: { enabled: true },
                metadata: { contestId: String(contestId), email: req.dbUser.email },
            })
            res.send({ clientSecret: paymentIntent.client_secret, contestId: String(contestId) })
        }))

        // Record a successful registration. For paid contests the server
        // verifies the Stripe PaymentIntent actually succeeded for the right
        // amount and contest before inserting the payment.
        app.post('/payments', verifyToken, assertActive, asyncHandler(async (req, res) => {
            const { contestId, paymentIntentId } = req.body || {}
            if (!contestId) throw httpError(400, 'Contest id is required')

            const contest = await contestsCollection.findOne({ _id: toObjectId(contestId, 'contest id') })
            if (!contest) return res.status(404).send({ message: 'Contest not found' })
            if (contest.creatorEmail === req.dbUser.email) throw httpError(400, 'You cannot enter a contest you created')
            if (!canEnter(contest)) throw httpError(400, 'This contest is not open for entry')

            const entryFee = Number(contest.entryFee) || 0
            let transactionId = 'FREE'

            if (entryFee > 0) {
                if (!paymentIntentId) throw httpError(400, 'Payment confirmation is required')
                const paymentIntent = await stripe.paymentIntents.retrieve(paymentIntentId)
                const paidCents = Math.round(entryFee * 100)
                const ok =
                    paymentIntent?.status === 'succeeded' &&
                    paymentIntent?.amount === paidCents &&
                    paymentIntent?.metadata?.contestId === String(contestId) &&
                    paymentIntent?.metadata?.email === req.dbUser.email
                if (!ok) throw httpError(400, 'Payment could not be verified')
                transactionId = paymentIntentId
            }

            const { created, payment } = await registerEntry({
                contest, email: req.dbUser.email, name: req.dbUser.name, transactionId, entryFee,
            })
            // The webhook may have recorded this entry first — that is fine, not an error.
            if (!created && transactionId === 'FREE') {
                return res.status(409).send({ message: 'You are already registered for this contest' })
            }
            res.send({ insertedId: payment._id, receiptNo: payment.receiptNo })
        }))

        // A user's payments (self or admin), each enriched with its contest's
        // current result so the UI can show win/loss/pending accurately.
        app.get('/payments/:email', verifyToken, asyncHandler(async (req, res) => {
            const { email } = req.params
            if (!isSelfOrAdmin(req, email)) {
                return res.status(403).send({ message: 'Forbidden access' })
            }
            const payments = await paymentsCollection.find({ participantEmail: email }).sort({ date: -1 }).toArray()
            const mySubs = await taskSubmitsCollection.find({ participantEmail: email }).toArray()
            const subByContest = new Map(mySubs.map(x => [x.contestId, x]))
            const enriched = await Promise.all(
                payments.map(async payment => {
                    let contest = null
                    if (payment?.contestId && ObjectId.isValid(payment.contestId)) {
                        contest = await contestsCollection.findOne({ _id: new ObjectId(payment.contestId) })
                    }
                    const sub = subByContest.get(String(payment.contestId))
                    return {
                        ...payment,
                        submission: sub
                            ? { _id: sub._id, answer: sub.answer, links: sub.links || [], images: sub.images || [], feedback: sub.feedback || '', shortlisted: !!sub.shortlisted, updatedAt: sub.updatedAt || sub.submittedAt }
                            : null,
                        contest: contest
                            ? {
                                  status: contest.status,
                                  contestResult: contest.contestResult,
                                  winnerEmail: contest.winnerEmail,
                                  winnerName: contest.winnerName,
                                  deadline: contest.deadline,
                                  taskSubmited: contest.taskSubmited,
                              }
                            : null,
                    }
                })
            )
            res.send(enriched)
        }))

        // -------------------------------------------------------------------
        // Saved (bookmarked) contests
        // -------------------------------------------------------------------

        // Ids only — cheap enough to load once and drive every bookmark icon.
        app.get('/saved/ids', verifyToken, asyncHandler(async (req, res) => {
            const rows = await savedCollection.find({ email: req.dbUser.email }).project({ contestId: 1, _id: 0 }).toArray()
            res.send(rows.map(r => r.contestId))
        }))

        // Full contest documents for the "Saved" page, newest save first.
        app.get('/saved', verifyToken, asyncHandler(async (req, res) => {
            const rows = await savedCollection.find({ email: req.dbUser.email }).sort({ createdAt: -1 }).toArray()
            const ids = rows.filter(r => ObjectId.isValid(r.contestId)).map(r => new ObjectId(r.contestId))
            const contests = await contestsCollection.find({ _id: { $in: ids } }).toArray()
            const byId = new Map(contests.map(c => [String(c._id), c]))
            res.send(rows.map(r => byId.get(r.contestId)).filter(Boolean))
        }))

        app.put('/saved/:contestId', verifyToken, asyncHandler(async (req, res) => {
            const contestId = String(toObjectId(req.params.contestId, 'contest id'))
            const exists = await contestsCollection.countDocuments({ _id: new ObjectId(contestId) })
            if (!exists) return res.status(404).send({ message: 'Contest not found' })
            await savedCollection.updateOne(
                { email: req.dbUser.email, contestId },
                { $setOnInsert: { createdAt: new Date() } },
                { upsert: true }
            )
            res.send({ saved: true })
        }))

        app.delete('/saved/:contestId', verifyToken, asyncHandler(async (req, res) => {
            await savedCollection.deleteOne({ email: req.dbUser.email, contestId: String(req.params.contestId) })
            res.send({ saved: false })
        }))

        // Newsletter signup (public). Idempotent per email.
        app.post('/subscribe', asyncHandler(async (req, res) => {
            const email = String(req.body?.email || '').trim().toLowerCase()
            if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) throw httpError(400, 'Please enter a valid email address')
            await subscribersCollection.updateOne({ email }, { $setOnInsert: { email, createdAt: new Date() } }, { upsert: true })
            res.send({ subscribed: true })
        }))

        // -------------------------------------------------------------------
        // Notifications (in-app)
        // -------------------------------------------------------------------

        // Deadline-driven reminders have no triggering request, so they are
        // created lazily the next time the person checks. `key` makes each one fire once.
        const syncReminders = async user => {
            const now = new Date()
            const soon = new Date(now.getTime() + 24 * 60 * 60 * 1000).toISOString()
            // Entrants: closing within 24h and nothing submitted yet.
            const mine = await paymentsCollection.find({ participantEmail: user.email, status: 'Success' }).project({ contestId: 1 }).toArray()
            const ids = mine.filter(p => ObjectId.isValid(p.contestId)).map(p => new ObjectId(p.contestId))
            if (ids.length) {
                const closing = await contestsCollection.find({
                    _id: { $in: ids }, status: 'Accepted', contestResult: { $ne: 'Declared Winner' },
                    deadline: { $gt: now.toISOString(), $lte: soon },
                }).toArray()
                if (closing.length) {
                    const done = new Set((await taskSubmitsCollection.find({ participantEmail: user.email, contestId: { $in: closing.map(c => String(c._id)) } }).project({ contestId: 1 }).toArray()).map(x => x.contestId))
                    for (const c of closing.filter(c => !done.has(String(c._id)))) {
                        await notify(user.email, { type: 'closing_soon', key: `closing:${c._id}`, title: 'Closing within 24 hours', body: `${c.contestName}: you have not submitted yet`, link: '/dashboard/myContest' })
                    }
                }
            }
            // Hosts: deadline passed, winner still to pick.
            if (user.role === 'creator' || user.role === 'admin') {
                const due = await contestsCollection.find({
                    creatorEmail: user.email, status: 'Accepted', contestResult: { $ne: 'Declared Winner' },
                    deadline: { $lt: now.toISOString() }, participation: { $gt: 0 },
                }).toArray()
                for (const c of due) {
                    await notify(user.email, { type: 'winner_due', key: `winner-due:${c._id}`, title: 'Time to pick a winner', body: `${c.contestName} has closed`, link: `/dashboard/contestSubmitDetails/${c._id}` })
                }
            }
        }

        app.get('/notifications', verifyToken, asyncHandler(async (req, res) => {
            try { await syncReminders(req.dbUser) } catch (err) { console.error('reminders failed:', err.message) }
            const limit = Math.min(Math.max(parseInt(req.query.limit) || 30, 1), 100)
            const filter = { email: req.dbUser.email }
            if (req.query.unread === 'true') filter.read = false
            const [items, unread] = await Promise.all([
                notificationsCollection.find(filter).sort({ createdAt: -1 }).limit(limit).toArray(),
                notificationsCollection.countDocuments({ email: req.dbUser.email, read: false }),
            ])
            res.send({ items, unread })
        }))

        app.post('/notifications/read-all', verifyToken, asyncHandler(async (req, res) => {
            const result = await notificationsCollection.updateMany({ email: req.dbUser.email, read: false }, { $set: { read: true } })
            res.send({ updated: result.modifiedCount })
        }))

        app.patch('/notifications/:id/read', verifyToken, asyncHandler(async (req, res) => {
            await notificationsCollection.updateOne({ _id: toObjectId(req.params.id, 'notification id'), email: req.dbUser.email }, { $set: { read: true } })
            res.send({ read: true })
        }))

        app.delete('/notifications/:id', verifyToken, asyncHandler(async (req, res) => {
            await notificationsCollection.deleteOne({ _id: toObjectId(req.params.id, 'notification id'), email: req.dbUser.email })
            res.send({ deleted: true })
        }))

        // -------------------------------------------------------------------
        // Dashboard stats — shaped by the caller's role
        // -------------------------------------------------------------------
        app.get('/stats', verifyToken, asyncHandler(async (req, res) => {
            const { email, role } = req.dbUser
            const now = new Date().toISOString()

            const [entries, wins, saved, myPayments] = await Promise.all([
                paymentsCollection.countDocuments({ participantEmail: email, status: 'Success' }),
                contestsCollection.find({ winnerEmail: email }).toArray(),
                savedCollection.countDocuments({ email }),
                paymentsCollection.find({ participantEmail: email, status: 'Success' }).toArray(),
            ])
            const ids = myPayments.filter(p => ObjectId.isValid(p.contestId)).map(p => new ObjectId(p.contestId))
            const joined = ids.length ? await contestsCollection.find({ _id: { $in: ids } }).toArray() : []
            const upcoming = joined
                .filter(c => c.deadline && c.deadline > now && c.contestResult !== 'Declared Winner')
                .sort((a, b) => a.deadline.localeCompare(b.deadline)).slice(0, 4)
                .map(c => ({ _id: c._id, contestName: c.contestName, deadline: c.deadline }))
            const participant = {
                entries, wins: wins.length, saved,
                prizeWon: wins.reduce((n, c) => n + (Number(c.prize) || 0), 0),
                winRate: entries ? Math.round((wins.length / entries) * 100) : 0,
                upcoming,
            }

            if (role === 'admin') {
                const [users, creators, contests, pending, accepted, payments, revenueAgg, creatorRequests, payoutAgg] = await Promise.all([
                    usersCollection.countDocuments(),
                    usersCollection.countDocuments({ role: 'creator' }),
                    contestsCollection.countDocuments(),
                    contestsCollection.countDocuments({ status: 'Pending' }),
                    contestsCollection.countDocuments({ status: 'Accepted' }),
                    paymentsCollection.countDocuments({ status: 'Success' }),
                    paymentsCollection.aggregate([
                        { $match: { status: 'Success' } },
                        { $group: { _id: null, total: { $sum: '$entryFee' } } },
                    ]).toArray(),
                    usersCollection.countDocuments({ 'creatorRequest.status': 'pending' }),
                    payoutsCollection.aggregate([
                        { $match: { status: 'pending' } },
                        { $group: { _id: null, count: { $sum: 1 }, amount: { $sum: '$amount' } } },
                    ]).toArray(),
                ])
                return res.send({ role, users, creators, contests, pending, accepted, creatorRequests, pendingPayouts: payoutAgg[0]?.count || 0, pendingPayoutAmount: payoutAgg[0]?.amount || 0, allEntries: payments, revenue: revenueAgg[0]?.total || 0, participant })
            }

            if (role === 'creator') {
                const mine = await contestsCollection.find({ creatorEmail: email }).toArray()
                const accepted = mine.filter(c => c.status === 'Accepted')
                const participants = mine.reduce((n, c) => n + (Number(c.participation) || 0), 0)
                const revenue = mine.reduce((n, c) => n + (Number(c.participation) || 0) * (Number(c.entryFee) || 0), 0)
                const awaitingWinner = accepted.filter(c => c.contestResult !== 'Declared Winner' && c.deadline && c.deadline < now).length
                const top = [...mine].sort((a, b) => (b.participation || 0) - (a.participation || 0)).slice(0, 5)
                    .map(c => ({ _id: c._id, contestName: c.contestName, participation: c.participation || 0, status: c.status }))
                return res.send({
                    role, total: mine.length, accepted: accepted.length,
                    pending: mine.filter(c => c.status === 'Pending').length,
                    drafts: mine.filter(c => c.status === 'Draft').length,
                    rejected: mine.filter(c => c.status === 'Rejected').length,
                    participants, revenue, awaitingWinner, top, participant,
                })
            }

            res.send({ role, ...participant, participant })
        }))


        // 404 for anything unmatched.
        app.use((req, res) => {
            res.status(404).send({ message: 'Route not found' })
        })

        // Centralized error handler — turns thrown errors into JSON responses.
        // eslint-disable-next-line no-unused-vars
        app.use((err, req, res, next) => {
            const status = err.status || 500
            if (status >= 500) console.error(err)
            res.status(status).send({ message: err.message || 'Internal server error' })
        })

        // Fire and forget: must not delay the first request.
        ensureIndexes().catch(err => console.error('index setup failed:', err.message))
    } catch (err) {
        console.error(err)
    }
}
ready = run()

app.get('/', (req, res) => {
    res.send('Hello from Contest Corner server')
})

// Vercel runs the exported app as a serverless function; only listen locally.
if (!process.env.VERCEL) {
    app.listen(port, () => {
        console.log(`Contest Corner server is running on port: ${port}`)
    })
}

module.exports = app
