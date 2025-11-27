// server.js (archivo completo con las mejoras)
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const path = require('path');
const bodyParser = require('body-parser');
const mysql = require('mysql2');
const multer = require('multer');
const xlsx = require('xlsx');
const upload = multer({ dest: 'uploads/' });
const app = express();
require('dotenv').config();

// -------------------- Middleware --------------------
app.use(session({
  secret: 'secretKey',
  resave: false,
  saveUninitialized: false,
}));
app.use(express.json()); // Para recibir JSON en PUT
app.use(bodyParser.urlencoded({ extended: true }));

// Servir archivos estáticos (CSS, JS, imágenes)
app.use(express.static(path.join(__dirname, 'public'), { index: false }));

// -------------------- Conexión MySQL --------------------
const connection = mysql.createConnection({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASS,
  database: process.env.DB_NAME,
  timezone: 'America/Tijuana'
});
connection.connect(err => {
  if (err) {
    console.error('Error conectando a MySQL:', err);
    return;
  }
  console.log('Conexión exitosa a MySQL');
});



// Escapa texto para insertar en HTML (previene XSS básico)
function escapeHtml(str = '') {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function sendSuccess(req, res, action, returnUrl = '/') {
  const message = `${escapeHtml(action)} guardado de manera correcta`;

  const wantsJson = req.headers['accept'] && req.headers['accept'].includes('application/json');
  if (wantsJson) {
    return res.json({ success: true, message });
  }

  const html = `<!DOCTYPE html>
  <html lang="es">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Acción realizada</title>
    <style>
      html, body {
        height: 100%;
        margin: 0;
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        background: linear-gradient(to bottom right, #0a0f24, #00132d);
        color: white;
      }

      .container {
        height: 100%;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        padding: 2rem;
        box-sizing: border-box;
        text-align: center;
      }

      h1 {
        font-size: 2.8rem;
        margin-bottom: 1.5rem;
        color: #7df9ff;
        text-shadow: 0 0 12px rgba(0, 255, 255, 0.7);
      }

      .card {
        background: rgba(0, 0, 0, 0.25);
        padding: 2.5rem;
        border-radius: 18px;
        backdrop-filter: blur(6px);
        box-shadow: 0 0 18px rgba(0, 255, 255, 0.25);
        max-width: 900px;
        width: 100%;
      }

      .big-button {
        margin-top: 2rem;
        display: inline-block;
        width: 100%;
        max-width: 900px;
        padding: 16px 20px;
        font-size: 1.2rem;
        border-radius: 12px;
        border: none;
        cursor: pointer;
        text-decoration: none;
        background: #0096ff;
        color: white;
        font-weight: bold;
        box-shadow: 0 0 10px #0096ff, 0 0 20px #0096ff inset;
        transition: 0.2s ease;
      }

      .big-button:hover {
        background: #00c8ff;
        box-shadow: 0 0 15px #00c8ff, 0 0 25px #00c8ff inset;
        transform: translateY(-2px);
      }

      @media (max-width: 600px) {
        h1 { font-size: 2rem; }
        .card { padding: 1.5rem; }
        .big-button { font-size: 1rem; }
      }
    </style>
  </head>

  <body>
    <div class="container">
      <div class="card">
        <h1>${escapeHtml(message)}</h1>
      </div>

      <button class="big-button" onclick="window.location.href='${escapeHtml(returnUrl)}'">
        Volver
      </button>
    </div>
  </body>
  </html>`;

  res.send(html);
}


function requireLogin(req, res, next) {
  if (!req.session.user) {
    return res.redirect('/login.html');
  }
  next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (req.session.user && roles.includes(req.session.user.tipo_usuario || req.session.user.rol)) {
      next();
    } else {
      const html = `
        <html>
        <head>
          <link rel="stylesheet" href="/styles.css">
          <title>Acceso Denegado</title>
        </head>
        <body style="font-family: Arial, sans-serif; text-align: center; margin-top: 100px;">
          <h1 style="color:red;">Acceso denegado</h1>
          <p>No tienes permisos para acceder a esta sección.</p>
          <button style="padding:10px 20px; background-color:#007BFF; color:white; border:none; border-radius:5px; cursor:pointer;"
            onclick="window.location.href='/'">Volver al inicio</button>
        </body>
        </html>
      `;
      res.status(403).send(html);
    }
  };
}

// -------------------- Rutas --------------------

// Página principal protegida
app.get('/', requireLogin, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Evitar acceso directo a index.html
app.get('/index.html', requireLogin, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Registrar usuario
app.post('/registrar', async (req, res) => {
  const { nombre, correo, password, rol } = req.body;
  try {
    connection.query('SELECT * FROM usuarios WHERE correo = ?', [correo], async (err, results) => {
      if (err) return res.status(500).send('Error en el servidor');
      if (results.length > 0) return res.status(400).send('El correo ya está registrado');

      const salt = await bcrypt.genSalt(10);
      const password_hash = await bcrypt.hash(password, salt);

      connection.query(
        'INSERT INTO usuarios (nombre, correo, password_hash, rol) VALUES (?, ?, ?, ?)',
        [nombre, correo, password_hash, rol],
        (err2) => {
          if (err2) return res.status(500).send('Error al registrar usuario');
          // Usamos la vista de éxito personalizada
          sendSuccess(req, res, 'Registro de usuario', '/login.html');
        }
      );
    });
  } catch (error) {
    res.status(500).send('Error interno del servidor');
  }
});

// Login
app.post('/login', (req, res) => {
  const { correo, password } = req.body;
  connection.query('SELECT * FROM usuarios WHERE correo = ?', [correo], async (err, results) => {
    if (err) return res.status(500).send('Error en el servidor');

    //FALTA ESTILIZAR ESTE MENSAJE DE USUARIO NO ENCONTRADO Y AGREGAR BOTÓN DE REGRESAR
    if (results.length === 0) return res.status(400).send('Usuario no encontrado');

    const user = results[0];
    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) return res.status(400).send('Contraseña incorrecta');

    req.session.user = { id: user.id, nombre: user.nombre, correo: user.correo, rol: user.rol };
    // Mostrar página de éxito y botón para ir al inicio
    sendSuccess(req, res, 'Inicio de sesión', '/');
  });
});

// Logout
app.get('/logout', (req, res) => {
  req.session.destroy();
  res.redirect('/login.html');
});

// Agregar instrumento
app.post('/agregar-instrumento', requireRole('ASISTENTE','ADMIN'), requireLogin, (req, res) => {
  const { nombre, categoria, estado, ubicacion } = req.body;
  if (!nombre || !categoria) return res.status(400).send('Nombre y categoría son obligatorios');

  const estadoFinal = estado || 'DISPONIBLE';
  connection.query(
    'INSERT INTO instrumentos (nombre, categoria, estado, ubicacion) VALUES (?, ?, ?, ?)',
    [nombre, categoria, estadoFinal, ubicacion],
    (err) => {
      if (err) return res.status(500).send('Error al guardar instrumento');
      sendSuccess(req, res, 'Registro de instrumento', '/');
    }
  );
});

// Lista de instrumentos 
app.get('/instrumentos', requireLogin, requireRole('ASISTENTE','ADMIN','AUDITOR'), (req, res) => {
  connection.query('SELECT * FROM instrumentos ORDER BY nombre ASC', (err, results) => {
    if (err) return res.status(500).send('Error en el servidor');

    res.send(`
  <!DOCTYPE html>
  <html lang="es">
  <head>
    <meta charset="UTF-8">
    <title>Instrumentos Médicos</title>

    <!-- Bootstrap -->
    <link
      href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css"
      rel="stylesheet"
    >

    <!-- Íconos -->
    <link
      href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.5/font/bootstrap-icons.css"
      rel="stylesheet"
    >

    <style>

      /* === FONDO OSCURO CON BRILLO NEÓN === */
      body {
        background: #0b0f19;
        color: #e0e8ff;
        font-family: "Segoe UI", sans-serif;
        padding: 40px;
        min-height: 100vh;
      }

      /* === CARD PRINCIPAL === */
      .card-table {
        background: rgba(20, 25, 40, 0.85);
        border-radius: 18px;
        padding: 30px;
        border: 1px solid rgba(0, 255, 170, 0.25);
        box-shadow: 0 0 25px rgba(0,255,170,0.15);
        max-width: 1100px;
        margin: auto;
      }

      /* === TÍTULO === */
      h2 {
        text-align: center;
        margin-bottom: 25px;
        color: #7dfcfe;
        font-weight: bold;
        text-shadow: 0 0 8px rgba(0, 255, 255, 0.6);
      }

      /* === TABLA ESTILO NEÓN === */
      table {
        width: 100%;
        border-collapse: collapse;
        color: #e0e8ff;
      }

      thead {
        background: rgba(0,255,170,0.15);
        border-bottom: 1px solid rgba(0,255,170,0.4);
      }

      th {
        padding: 14px;
        text-align: left;
        font-size: 16px;
        letter-spacing: 0.5px;
        color: #6affc5;
        text-shadow: 0 0 5px rgba(0,255,170,0.6);
      }

      td {
        padding: 12px;
        border-bottom: 1px solid rgba(255,255,255,0.10);
        font-size: 15px;
      }

      tr:hover {
        background: rgba(0,255,170,0.08);
        transition: 0.2s;
      }

      /* === BOTÓN VOLVER estilo neón === */
      button {
        margin-top: 25px;
        background: #00e6a8;
        color: #0b0f19;
        border: none;
        padding: 12px 25px;
        border-radius: 12px;
        cursor: pointer;
        font-size: 18px;
        display: block;
        margin-left: auto;
        margin-right: auto;
        font-weight: bold;
        box-shadow: 0 0 12px #00e6a8;
        transition: 0.2s;
      }

      button:hover {
        background: #00c48d;
        box-shadow: 0 0 20px #00ffbf;
      }

    </style>

  </head>
  <body>

    <div class="card-table">
      <h2><i class="bi bi-clipboard2-pulse"></i> Lista de Instrumentos Médicos</h2>

      <div class="table-responsive">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Nombre</th>
              <th>Categoría</th>
              <th>Estado</th>
              <th>Ubicación</th>
            </tr>
          </thead>
          <tbody>
            ${results.map(item => `
              <tr>
                <td>${item.id}</td>
                <td>${escapeHtml(item.nombre)}</td>
                <td>${escapeHtml(item.categoria)}</td>
                <td>${escapeHtml(item.estado)}</td>
                <td>${escapeHtml(item.ubicacion)}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>

      <button onclick="window.location.href='/'">
        <i class="bi bi-arrow-left-circle"></i> Volver
      </button>
    </div>

  </body>
  </html>
`);

  });
});


// Actualizar instrumento
app.put('/api/instrumentos/:id', requireLogin, requireRole('ADMIN'), (req, res) => {
  const { nombre, categoria, estado, ubicacion } = req.body;
  const instrumentoId = req.params.id;

  connection.query(
    'UPDATE instrumentos SET nombre = ?, categoria = ?, estado = ?, ubicacion = ? WHERE id = ?',
    [nombre, categoria, estado, ubicacion, instrumentoId],
    (err, result) => {
      if (err) return res.status(500).send('Error al actualizar instrumento');
      if (result.affectedRows === 0) return res.status(404).send('Instrumento no encontrado');

      // Si la petición viene desde fetch/ajax (application/json) devolvemos JSON,
      // si viene desde navegador o formulario devolvemos la página de éxito.
      sendSuccess(req, res, 'Actualización de instrumento', '/instrumentos');
    }
  );
});

// Eliminar instrumento
app.delete('/api/instrumentos/:id', requireLogin, requireRole('ADMIN'), (req, res) => {
  const instrumentoId = req.params.id;

  connection.query(
    'DELETE FROM instrumentos WHERE id = ?',
    [instrumentoId],
    (err, result) => {
      if (err) {
        console.error('Error al eliminar instrumento:', err);
        return res.status(500).send('Error al eliminar instrumento');
      }

      if (result.affectedRows === 0) {
        return res.status(404).send('Instrumento no encontrado');
      }

      sendSuccess(req, res, 'Eliminación de instrumento', '/instrumentos');
    }
  );
});

// Buscar instrumentos en tiempo real
app.get('/buscar-instrumentos', requireLogin, requireRole('ASISTENTE','ADMIN','AUDITOR'), (req, res) => {
  const query = req.query.query || '';
  const sql = `
    SELECT id, nombre, categoria, estado, ubicacion
    FROM instrumentos
    WHERE nombre LIKE ? OR categoria LIKE ? OR estado LIKE ? OR ubicacion LIKE ?
    ORDER BY nombre ASC
  `;
  const likeQuery = `%${query}%`;
  connection.query(sql, [likeQuery, likeQuery, likeQuery, likeQuery], (err, results) => {
    if (err) {
      console.error('Error en la consulta:', err);
      return res.status(500).json({ error: 'Error en la consulta' });
    }
    res.json(results);
  });
});

// Ruta para subir Excel e insertar en tabla instrumentos
app.post('/upload-instrumentos', upload.single('excelFile'), requireLogin, requireRole('ASISTENTE','ADMIN'), (req, res) => {
  if (!req.file) return res.status(400).send('No se envió ningún archivo');

  const filePath = req.file.path;
  const workbook = xlsx.readFile(filePath);
  const sheetName = workbook.SheetNames[0];
  const data = xlsx.utils.sheet_to_json(workbook.Sheets[sheetName]);

  // Inserta cada fila
  const tasks = data.map(row => {
    return new Promise((resolve, reject) => {
      const { nombre, categoria, estado, ubicacion } = row;
      const sql = `INSERT INTO instrumentos (nombre, categoria, estado, ubicacion) VALUES (?, ?, ?, ?)`;
      connection.query(sql, [nombre, categoria, estado, ubicacion], err => {
        if (err) return reject(err);
        resolve();
      });
    });
  });

  Promise.all(tasks)
    .then(() => {
      sendSuccess(req, res, 'Carga de instrumentos desde Excel', '/');
    })
    .catch(err => {
      console.error('Error al insertar datos desde Excel:', err);
      res.status(500).send('Error al procesar el archivo Excel');
    });
});

// Ruta para descargar Excel con todos los instrumentos
app.get('/download-instrumentos', requireLogin, requireRole('ASISTENTE','ADMIN','AUDITOR'), (req, res) => {
  const sql = `SELECT nombre, categoria, estado, ubicacion FROM instrumentos ORDER BY nombre ASC`;
  connection.query(sql, (err, results) => {
    if (err) throw err;

    const worksheet = xlsx.utils.json_to_sheet(results);
    const workbook = xlsx.utils.book_new();
    xlsx.utils.book_append_sheet(workbook, worksheet, 'Instrumentos');

    const filePath = path.join(__dirname, 'uploads', 'instrumentos.xlsx');
    xlsx.writeFile(workbook, filePath);
    res.download(filePath, 'instrumentos.xlsx');
  });
});


const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Servidor corriendo en http://localhost:${PORT}`));
