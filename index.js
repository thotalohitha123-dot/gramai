const express = require('express');
const cors = require('cors');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
require('dotenv').config();

const app = express();

// Middleware Settings
app.use(cors());
app.use(express.json());

/**
 * ==========================================================================
 * 1. DATABASE CONNECTION POOL
 * ==========================================================================
 */
const db = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'telangana_village_db',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
}).promise();

/**
 * ==========================================================================
 * 2. EMAIL TRANSPORTER CONFIGURATION (Nodemailer)
 * ==========================================================================
 */
const transporter = nodemailer.createTransport({
    service: process.env.EMAIL_SERVICE || 'gmail',
    auth: {
        user: process.env.EMAIL_USER, // మీ అఫీషియల్ ఈమెయిల్ ఐడి
        pass: process.env.EMAIL_PASS  // మీ ఈమెయిల్ యాప్ పాస్‌వర్డ్
    }
});

/**
 * ==========================================================================
 * 3. USER REGISTRATION & EMAIL CONFIRMATION DISPATCH
 * ==========================================================================
 */
app.post('/api/auth/register', async (req, res) => {
    const { fullname, email, mobile_number, password } = req.body;
    
    if (!fullname || !email || !password) {
        return res.status(400).json({ success: false, message: "అన్ని వివరాలను సరిగ్గా పూరించండి / Please supply all required profile fields." });
    }

    try {
        // ఈమెయిల్ ఆల్రెడీ రిజిస్టర్ అయిందో లేదో చెక్ చేయడం
        const [existingUsers] = await db.query('SELECT id FROM users WHERE email = ?', [email]);
        if (existingUsers.length > 0) {
            return res.status(400).json({ success: false, message: "ఈ ఈమెయిల్ ఐడి ఇప్పటికే రిజిస్టర్ చేయబడింది / Email already exists." });
        }

        // పాస్‌వర్డ్ హ్యాషింగ్ మరియు వెరిఫికేషన్ టోకెన్ జనరేషన్
        const hashedPassword = await bcrypt.hash(password, 10);
        const verificationToken = crypto.randomBytes(32).toString('hex');

        // డేటాబేస్ లో యూజర్ రికార్డ్ సేవ్ చేయడం
        await db.query(
            'INSERT INTO users (fullname, email, mobile_number, password, verification_token) VALUES (?, ?, ?, ?, ?)',
            [fullname, email, mobile_number || null, hashedPassword, verificationToken]
        );

        // వెరిఫికేషన్ లింక్ క్రియేషన్
        const port = process.env.PORT || 5000;
        const confirmationUrl = `http://localhost:${port}/api/auth/confirm/${verificationToken}`;

        // ఈమెయిల్ పంపే కాన్ఫిగరేషన్
        const mailOptions = {
            from: process.env.EMAIL_USER,
            to: email,
            subject: 'ఖాతా ధృవీకరణ - తెలంగాణ గ్రామ సమాచార పోర్టల్',
            html: `
                <div style="font-family: Arial, sans-serif; max-width: 600px; border: 1px solid #e2e8f0; padding: 20px; border-radius: 12px; border-top: 8px solid #065f46;">
                    <h2 style="color: #065f46;">⛰️ తెలంగాణ గ్రామ సమాచార పోర్టల్</h2>
                    <p>నమస్కారం <strong>${fullname}</strong>,</p>
                    <p>తెలంగాణ డిజిటల్ గవర్నెన్స్ పోర్టల్‌లో రిజిస్టర్ చేసుకున్నందుకు ధన్యవాదాలు. మీ ఈమెయిల్ ఐడిని ధృవీకరించి మీ ఖాతాను యాక్టివేట్ చేయడానికి క్రింది బటన్‌ను క్లిక్ చేయండి:</p>
                    <a href="${confirmationUrl}" style="display: inline-block; background-color: #065f46; color: white; padding: 12px 24px; text-decoration: none; font-weight: bold; border-radius: 6px; margin: 20px 0;">Verify My Account / ఖాతాను ధృవీకరించు</a>
                    <p style="font-size: 12px; color: #64748b;">ఒకవేళ మీరు ఈ రిజిస్ట్రేషన్ చేయకపోతే, ఈ ఈమెయిల్‌ను విస్మరించవచ్చు.</p>
                </div>
            `
        };

        await transporter.sendMail(mailOptions);
        res.status(201).json({ success: true, message: "రిజిస్ట్రేషన్ విజయవంతమైంది! మీ ఈమెయిల్ ఇన్బాక్స్ తనిఖీ చేయండి / Registration successful! Check your email to verify your account." });

    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

/**
 * ==========================================================================
 * 4. EMAIL LINK VERIFICATION ENDPOINT
 * ==========================================================================
 */
app.get('/api/auth/confirm/:token', async (req, res) => {
    const { token } = req.params;

    try {
        const [users] = await db.query('SELECT id FROM users WHERE verification_token = ?', [token]);
        if (users.length === 0) {
            return res.status(400).send('<h3>లింక్ చెల్లదు లేదా గడువు ముగిసింది / Invalid or expired verification token link.</h3>');
        }

        // యూజర్ స్టేటస్ అప్‌డేట్ చేయడం (is_verified = true)
        await db.query('UPDATE users SET is_verified = true, verification_token = NULL WHERE id = ?', [users[0].id]);
        
        res.send(`
            <div style="font-family: Arial, sans-serif; text-align: center; margin-top: 50px;">
                <h2 style="color: #065f46;">⛰️ తెలంగాణ గ్రామ సమాచార పోర్టల్</h2>
                <h3 style="color: #16a34a;">మీ ఖాతా విజయవంతంగా యాక్టివేట్ చేయబడింది!</h3>
                <p>ఇప్పుడు మీరు ఈ ట్యాబ్‌ను మూసివేసి పోర్టల్‌లో లాగిన్ అవ్వచ్చు. / Account activated successfully! You can close this tab and sign in.</p>
            </div>
        `);
    } catch (err) {
        res.status(500).send('<h3>సర్వర్ లోపం సంభవించింది / Server Error encountered.</h3>');
    }
});

/**
 * ==========================================================================
 * 5. USER SIGN IN (LOGIN)
 * ==========================================================================
 */
app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body;

    try {
        const [users] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
        if (users.length === 0) {
            return res.status(401).json({ success: false, message: "వివరాలు సరిపోలలేదు / Invalid credentials." });
        }

        const user = users[0];

        // ఈమెయిల్ వెరిఫై అవ్వకపోతే లాగిన్ ఆపడం
        if (!user.is_verified) {
            return res.status(403).json({ success: false, message: "దయచేసి మీ ఈమెయిల్‌కు పంపిన లింక్ ద్వారా ఖాతాను ధృవీకరించండి / Please confirm your email before signing in." });
        }

        // పాస్‌వర్డ్ చెక్ చేయడం
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(401).json({ success: false, message: "వివరాలు సరిపోలలేదు / Invalid credentials." });
        }

        // JWT టోకెన్ జనరేషన్
        const secretKey = process.env.JWT_SECRET || 'super_secret_key_12345';
        const token = jwt.sign(
            { id: user.id, role: user.role }, 
            secretKey, 
            { expiresIn: '24h' }
        );

        res.json({
            success: true,
            token,
            user: { id: user.id, fullname: user.fullname, email: user.email, role: user.role }
        });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

/**
 * ==========================================================================
 * 6. SIGN OUT (LOGOUT NOTES)
 * ==========================================================================
 * నోట్: JWT ఆర్కిటెక్చర్‌లో సైన్ అవుట్ అనేది ఫ్రంటెండ్‌లో ఉన్న టోకెన్‌ను 
 * (LocalStorage/SessionStorage నుండి) డిలీట్ చేయడం ద్వారా జరుగుతుంది. 
 * బ్యాకెండ్‌లో ప్రత్యేక రూట్ అవసరం లేదు, ఒకవేళ భద్రత కోసం టోకెన్ బ్లాక్‌లిస్ట్ 
 * చేయాలనుకుంటే ఉపయోగించవచ్చు.
 */
app.post('/api/auth/logout', (req, res) => {
    res.json({ success: true, message: "సక్సెస్‌ఫుల్‌గా సైన్ అవుట్ అయ్యారు / Logged out successfully." });
});

/**
 * ==========================================================================
 * SERVER INITIALIZATION
 * ==========================================================================
 */
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Server fully operational on port: ${PORT}`));