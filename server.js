const express = require('express');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const cors = require('cors');
const path = require('path');
const mysql = require('mysql2');

const app = express();
const PORT = 3000;

const pool = mysql.createPool({
    host: 'localhost',
    user: 'root',
    password: '123456789', 
    database: 'sistema_seguro',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});
const db = pool.promise();

app.use(express.json());
app.use(cors());
app.use(express.static(path.join(__dirname, 'public')));

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});

app.get('/api/publicKey', (req, res) => {
    res.json({ publicKey });
});

// REGISTRO SEGURO CORREGIDO
app.post('/api/register', async (req, res) => {
    const { username, encryptedAesKey, encryptedData, iv } = req.body;

    // Primero verificamos que lleguen los datos cifrados
    if (!username || !encryptedAesKey || !encryptedData || !iv) {
        return res.status(400).json({ error: 'Faltan datos cifrados en la petición.' });
    }

    try {
        // 1. Abrir el paquete híbrido
        const decryptedAesKey = crypto.privateDecrypt(
            { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
            Buffer.from(encryptedAesKey, 'base64')
        );

        const decipher = crypto.createDecipheriv('aes-256-cbc', decryptedAesKey, Buffer.from(iv, 'base64'));
        let password = decipher.update(encryptedData, 'base64', 'utf8');
        password += decipher.final('utf8');

        // 2. AHORA SÍ, validamos los datos ya desencriptados
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        const passwordRegex = /^(?=.*[A-Z]).{8,}$/;

        if (!emailRegex.test(username)) {
            return res.status(400).json({ error: 'El correo no es válido.' });
        }
        if (!passwordRegex.test(password)) {
            return res.status(400).json({ error: 'La contraseña debe tener 8 caracteres y una Mayúscula.' });
        }

        // 3. Hashear y guardar
        const passwordHash = await bcrypt.hash(password, 10);
        await db.execute('INSERT INTO usuarios (username, password_hash) VALUES (?, ?)', [username, passwordHash]);
        
        res.status(201).json({ message: 'Usuario registrado con éxito total.' });

    } catch (error) {
        console.error("ERROR REGISTRO:", error.message);
        if (error.code === 'ER_DUP_ENTRY') return res.status(400).json({ error: 'Ese correo ya existe.' });
        res.status(500).json({ error: 'Error al procesar el descifrado.' });
    }
});

// LOGIN SEGURO
app.post('/api/login', async (req, res) => {
    const { username, encryptedAesKey, encryptedData, iv } = req.body;
    try {
        const decryptedAesKey = crypto.privateDecrypt(
            { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
            Buffer.from(encryptedAesKey, 'base64')
        );
        const decipher = crypto.createDecipheriv('aes-256-cbc', decryptedAesKey, Buffer.from(iv, 'base64'));
        let decryptedPassword = decipher.update(encryptedData, 'base64', 'utf8');
        decryptedPassword += decipher.final('utf8');

        const [results] = await db.execute('SELECT * FROM usuarios WHERE username = ?', [username]);
        if (results.length === 0) return res.status(401).json({ error: 'Usuario no encontrado.' });

        const match = await bcrypt.compare(decryptedPassword, results[0].password_hash);
        if (match) res.json({ message: '¡Login exitoso!' });
        else res.status(401).json({ error: 'Contraseña incorrecta.' });
    } catch (error) {
        res.status(500).json({ error: 'Error en la seguridad.' });
    }
});

app.listen(PORT, () => {
    console.log(`🚀 Servidor listo en http://localhost:${PORT}`);
});