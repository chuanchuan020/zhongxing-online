const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
// 环境变量喵 所有密钥统一从.env读取
require('dotenv').config();

const app = express();
const PORT = process.env.SERVER_PORT || 3000;

// 文件上传
const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        const uploadDir = path.join(__dirname, 'public', 'uploads');
        if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });
        cb(null, uploadDir);
    },
    filename: function (req, file, cb) {
        const ext = path.extname(file.originalname) || '.jpg';
        cb(null, `img_${Date.now()}_${Math.floor(Math.random() * 10000)}${ext}`);
    }
});
const upload = multer({
    storage,
    limits: { fileSize: 10 * 1024 * 1024 }
});

// 全局基础中间件
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ limit: '10mb', extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

const JWT_SECRET = process.env.JWT_SECRET;
const DEV_MASTER_KEY = process.env.DEV_MASTER_KEY;
const DB_FILE = path.join(__dirname, 'database.json');

// 安全工具函数
/** 防XSS */
function sanitizeString(input, maxLength = 100) {
    if (typeof input !== 'string') return '';
    return input.replace(/[<>"'=]/g, '').trim().substring(0, maxLength);
}

/** Base64图片转本地 数据库仅存URL */
function saveBase64Image(base64Str, prefix = 'img') {
    if (!base64Str || !base64Str.startsWith('data:image/')) return base64Str;
    try {
        const matches = base64Str.match(/^data:image\/([A-Za-z-+]+);base64,(.+)$/);
        if (!matches) return '';
        const ext = matches[1] === 'jpeg' ? 'jpg' : matches[1];
        const buffer = Buffer.from(matches[2], 'base64');
        const uploadDir = path.join(__dirname, 'public', 'uploads');
        if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });
        const filename = `${prefix}_${Date.now()}_${Math.floor(Math.random() * 10000)}.${ext}`;
        const fullPath = path.join(uploadDir, filename);
        fs.writeFileSync(fullPath, buffer);
        return `/uploads/${filename}`;
    } catch (e) {
        console.error("图片存储失败喵:", e);
        return '';
    }
}

//  限流
const globalLimiter = rateLimit({
    windowMs: 1 * 60 * 1000,
    max: 100,
    message: { code: 429, msg: "访问频率过高 请稍后重试喵" }
});
app.use('/api/', globalLimiter);

const authLimiter = rateLimit({
    windowMs: 1 * 60 * 1000,
    max: 5,
    message: { code: 429, msg: "账号操作频繁 请稍后再试喵" }
});
app.use('/api/register', authLimiter);
app.use('/api/login', authLimiter);

// JSON数据库原子持久化逻辑
let db = {
    sysData: { nextUid: 10017, nextOcId: 2, nextWorldId: 100 },
    users: [], wallets: {}, inventories: {}, userStates: {},
    worlds: {}, grid: {}, ocs: [], logs: [], messages: [], notices: []
};
let isDbDirty = false;
let isSaving = false;

function initDB() {
    if (fs.existsSync(DB_FILE)) {
        try {
            db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
        } catch (e) {
            console.error("数据库文件损坏喵");
        }
    } else {
        // const adminRawPwd = "xxxx";
        // const adminHash = bcrypt.hashSync(adminRawPwd, 10);
        // db.users.push({ uid: 10016, username: "admin", password: adminHash });
        isDbDirty = true;
    }
}

// 临时文件 防文件损坏
setInterval(async () => {
    if (isDbDirty && !isSaving) {
        isSaving = true;
        isDbDirty = false;
        const TMP_FILE = `${DB_FILE}.tmp`;
        try {
            await fs.promises.writeFile(TMP_FILE, JSON.stringify(db, null, 2), 'utf8');
            await fs.promises.rename(TMP_FILE, DB_FILE);
        } catch (err) {
            console.error("数据库写入异常喵", err);
            isDbDirty = true;
        } finally {
            isSaving = false;
        }
    }
}, 2000);

// 进程退出强制落盘
process.on('SIGINT', () => {
    if (isDbDirty) {
        try {
            fs.writeFileSync(`${DB_FILE}.tmp`, JSON.stringify(db, null, 2), 'utf8');
            fs.renameSync(`${DB_FILE}.tmp`, DB_FILE);
        } catch (e) { }
    }
    process.exit();
});

function saveDB() { isDbDirty = true; }
function addLog(action) {
    const time = new Date().toLocaleString();
    db.logs.push(`[${time}] ${sanitizeString(action, 200)}`);
    if (db.logs.length > 500) db.logs.shift();
    saveDB();
}

// 用户初始化、站内信封装
function initUserSession(username) {
    if (!db.wallets[username]) db.wallets[username] = 700;
    if (!db.userStates[username]) db.userStates[username] = { currentWorldId: null, lastSignInDate: '' };
    if (!db.messages[username]) db.messages[username] = [];
    saveDB();
}
function sendSiteMessage(username, title, content) {
    if (!db.messages[username]) db.messages[username] = [];
    db.messages[username].unshift({
        id: Date.now() + Math.random().toString(36).slice(2, 7),
        title: sanitizeString(title, 50),
        content: sanitizeString(content, 500),
        isRead: false,
        date: new Date().toLocaleString()
    });
    if (db.messages[username].length > 100) db.messages[username].pop();
    saveDB();
}

//  JWT登录鉴权中间件 
function verifyToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.json({ code: 401, msg: "未登录喵 请重新授权" });
    jwt.verify(token, JWT_SECRET, (err, decoded) => {
        if (err) return res.json({ code: 403, msg: " 曲奇饼干失效喵" });
        req.user = { username: String(decoded.username), uid: Number(decoded.uid) };
        next();
    });
}

//  业务
// 注册
app.post('/api/register', (req, res) => {
    const username = sanitizeString(req.body.username, 15);
    const phone = sanitizeString(req.body.phone, 11);
    const { password } = req.body;
    if (!username || !phone || !password) return res.json({ code: 400, msg: "参数不能为空喵" });
    // 模糊提示 防账号枚举
    const existUser = db.users.find(u => u.username === username || u.phone === phone);
    if (existUser) return res.json({ code: 400, msg: "账号信息已存在喵" });

    const hashedPwd = bcrypt.hashSync(password, 10);
    const newUid = db.sysData.nextUid++;
    db.users.push({ uid: newUid, username, phone, password: hashedPwd });
    initUserSession(username);
    sendSiteMessage(username, "欢迎喵", `您的UID：${newUid}，初始虚拟货币700`);
    res.json({ code: 200, msg: "注册成功喵", uid: newUid });
});

// 登录
app.post('/api/login', (req, res) => {
    const account = sanitizeString(req.body.account, 20);
    const { password } = req.body;
    if (!account || !password) return res.json({ code: 400, msg: "输入不能为空喵" });
    const user = db.users.find(u => u.username === account || String(u.uid) === account || u.phone === account);
    if (user && bcrypt.compareSync(password, user.password)) {
        initUserSession(user.username);
        const token = jwt.sign(
            { username: user.username, uid: user.uid },
            JWT_SECRET,
            { expiresIn: '7d' }
        );
        res.json({ code: 200, msg: "登录成功喵", user: { name: user.username, uid: user.uid }, token });
    } else {
        res.json({ code: 400, msg: "账号或密码错误喵" });
    }
});

// 签到、钱包、商城消费
app.get('/api/get_sign_status', verifyToken, (req, res) => {
    const username = req.user.username;
    const today = new Date().toISOString().split('T')[0];
    const signed = db.userStates[username]?.lastSignInDate === today;
    res.json({ code: 200, isSignedToday: signed, reward: 20 });
});
app.post('/api/sign_in', verifyToken, (req, res) => {
    const username = req.user.username;
    const today = new Date().toISOString().split('T')[0];
    const state = db.userStates[username];
    if (state.lastSignInDate === today) return res.json({ code: 400, msg: "今日已签到" });
    db.wallets[username] = (db.wallets[username] || 0) + 20;
    state.lastSignInDate = today;
    addLog(`【签到】${username}领取奖励`);
    sendSiteMessage(username, "签到奖励", "获得20虚拟货币喵");
    saveDB();
    res.json({ code: 200, balance: db.wallets[username] });
});

// 上传
app.post('/api/publish_oc', verifyToken, upload.single('img'), (req, res) => {
    const username = req.user.username;
    const name = sanitizeString(req.body.name, 6);
    if (!name || !req.file) return res.json({ code: 400, msg: "名称/图片缺失" });
    const imgPath = `/uploads/${req.file.filename}`;
    const newOc = {
        id: db.sysData.nextOcId++,
        name, author: username,
        age: sanitizeString(req.body.age, 10),
        bio: sanitizeString(req.body.bio, 200),
        img: imgPath, likedUsers: []
    };
    db.ocs.unshift(newOc);
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), 'utf8');
    saveDB();
    res.json({ code: 200, msg: "创建成功喵" });
});

// 地图（坐标+canvas画布逻辑）
app.post('/api/world/create', verifyToken, (req, res) => {
    const username = req.user.username;
    const { x, y, name, img } = req.body;
    const numX = parseInt(x), numY = parseInt(y);
    if (isNaN(numX) || isNaN(numY) || !sanitizeString(name, 10)) return res.json({ code: 400, msg: "参数非法" });
    const gridKey = `${numX},${numY}`;
    if (db.grid[gridKey]) return res.json({ code: 400, msg: "坐标已被占用了喵" });
    const imgUrl = saveBase64Image(img, 'world');
    const worldId = db.sysData.nextWorldId++;
    db.worlds[worldId] = {
        id: worldId, name, creator: username, img: imgUrl,
        residents: [], territories: [{ x: numX, y: numY, owner: username }]
    };
    db.grid[gridKey] = { worldId, owner: username };
    db.userStates[username].currentWorldId = worldId;
    saveDB();
    res.json({ code: 200, worldId });
});

// 站内信
app.get('/api/messages/get', verifyToken, (req, res) => {
    const list = db.messages[req.user.username] || [];
    const unread = list.filter(m => !m.isRead).length;
    res.json({ code: 200, messages: list, unreadCount: unread });
});

app.post('/api/dev/reset_database', (req, res) => {
    const { masterKey } = req.body;
    if (!masterKey || masterKey !== DEV_MASTER_KEY) {
        addLog("非法尝试重置数据库");
        return res.json({ code: 403, msg: "权限不足喵" });
    }
    // 重置数据
    db = {
        sysData: { nextUid: 10017, nextOcId: 2, nextWorldId: 100 },
        users: [], wallets: {}, inventories: {}, userStates: {},
        worlds: {}, grid: {}, ocs: [], logs: [], messages: [], notices: []
    };
    saveDB();
    res.json({ code: 200, msg: "数据库已重置喵" });
});

// 404兜底
app.use((req, res) => res.status(404).json({ code: 404, msg: "接口不存在喵" }));

// 启动服务
initDB();
app.listen(PORT, () => {
    console.log(`服务运行于端口 ${PORT}`);
});