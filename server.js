// CONFIGURACIÓN DE DEPENDENCIAS Y BASE DE DATOS
const express = require('express');
const session = require('express-session');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const path = require('path');
const fs = require('fs');
const multer = require('multer');
const xlsx = require('xlsx');
require('dotenv').config();

const app = express();
const port = 3000;

// Configuración de la conexión a la base de datos (Usando mysql2 con promesas)
const db = mysql.createConnection({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    port: process.env.DB_PORT || 3306 
}).promise();

// CONFIGURACIÓN DE MIDDLEWARES
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static('public')); // Para servir archivos estáticos (CSS, JS, imágenes)

// Configuración de multer para subir archivos Excel
const upload = multer({ dest: 'uploads/' });

// Configuración de Sesión
app.use(session({
    secret: process.env.SESSION_SECRET || 'clave_secreta_fisioterapia', 
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false } // Usar 'true' en producción con HTTPS
}));

// MIDDLEWARE DE AUTORIZACIÓN
const requireLogin = (req, res, next) => {
    if (req.session.isLoggedIn) {
        next();
    } else {
        res.redirect('/login.html?error=1'); // Redirigir si no está logueado
    }
};

const allowRoles = (roles) => (req, res, next) => {
    if (roles.includes(req.session.tipo_usuario)) {
        next();
    } else {
        res.status(403).send(renderHTML('Acceso Denegado', 
            `<h2 style="color: red;">❌ Acceso Denegado</h2>
             <p>No tiene permisos para acceder a este recurso.</p>
             <a href="/">Volver al Inicio</a>`
        ));
    }
};

// ====================================================================
// FUNCIONES DE VISTA (Rendering simplificado sin EJS)
// ====================================================================

/**
 * Genera una estructura HTML básica para las respuestas del servidor.
 * @param {string} title - Título de la página.
 * @param {string} bodyContent - Contenido HTML a inyectar en el body.
 */
function renderHTML(title, bodyContent) {
    return `
        <!DOCTYPE html>
        <html lang="es">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>${title}</title>
            <link rel="stylesheet" href="styles.css">
            <style>
                .response-container { max-width: 600px; margin: 40px auto; padding: 25px; background: #fff; border-radius: 12px; box-shadow: 0 4px 15px rgba(0,0,0,0.05); text-align: center; }
                .success { color: green; font-weight: bold; }
                .error { color: red; font-weight: bold; }
            </style>
        </head>
        <body>
            <div id="navbar"></div>
            <main class="main-container">
                <div class="response-container">
                    ${bodyContent}
                </div>
            </main>
            <script>
                fetch('/navbar.html').then(r => r.text()).then(d => {
                    document.getElementById('navbar').innerHTML = d;
                    // Lógica para cerrar sesión si está implementada en navbar.html
                });
            </script>
        </body>
        </html>
    `;
}

// ====================================================================
// RUTAS DE AUTENTICACIÓN Y ROLES
// ====================================================================

// Ruta para obtener el rol del usuario (utilizada por INDEX.HTML)
app.get('/tipo-usuario', (req, res) => {
    if (req.session.isLoggedIn) {
        return res.json({ tipo_usuario: req.session.tipo_usuario });
    }
    // Si no está logueado, responde 401 para que el frontend muestre el contenido público
    res.status(401).json({ error: 'No autenticado' });
});

// Ruta de Registro
app.post('/registro', async (req, res) => {
    const { nombre_usuario, password, codigo_acceso } = req.body;
    
    // 1. Verificar el código de acceso y obtener el rol
    let [rows] = await db.query('SELECT tipo_usuario FROM codigos_acceso WHERE codigo = ?', [codigo_acceso]);
    
    if (rows.length === 0) {
        return res.status(400).send(renderHTML('Error de Registro', 
            `<h2 class="error">❌ Código de Acceso Inválido</h2>
             <p>El código proporcionado no existe o no es válido. Vuelve a intentar o contacta al administrador.</p>
             <a href="/registro.html">Volver a Registrarse</a>`
        ));
    }
    
    const tipo_usuario = rows[0].tipo_usuario;
    
    try {
        // 2. Hashear la contraseña
        const password_hash = await bcrypt.hash(password, 10);
        
        // 3. Insertar nuevo usuario
        await db.query('INSERT INTO usuarios (nombre_usuario, password_hash, tipo_usuario) VALUES (?, ?, ?)', 
            [nombre_usuario, password_hash, tipo_usuario]);
        
        // 4. Iniciar sesión y redirigir
        req.session.isLoggedIn = true;
        req.session.user = nombre_usuario;
        req.session.tipo_usuario = tipo_usuario;
        
        res.send(renderHTML('Registro Exitoso', 
            `<h2 class="success">✅ Registro Exitoso</h2>
             <p>¡Bienvenido/a, ${nombre_usuario}! Has sido registrado/a como ${tipo_usuario}.</p>
             <a href="/">Ir al inicio</a>`
        ));

    } catch (err) {
        if (err.code === 'ER_DUP_ENTRY') {
            return res.status(400).send(renderHTML('Error de Registro', 
                `<h2 class="error">❌ Error: Usuario Existente</h2>
                 <p>El nombre de usuario "${nombre_usuario}" ya está en uso.</p>
                 <a href="/registro.html">Intentar con otro usuario</a>`
            ));
        }
        console.error('Error al registrar usuario:', err);
        res.status(500).send(renderHTML('Error del Servidor', `<h2 class="error">❌ Error Interno</h2><p>Ocurrió un error al intentar registrar.</p>`));
    }
});

// Ruta de Login
app.post('/login', async (req, res) => {
    const { nombre_usuario, password } = req.body;

    try {
        // 1. Buscar usuario
        let [rows] = await db.query('SELECT password_hash, tipo_usuario FROM usuarios WHERE nombre_usuario = ?', [nombre_usuario]);

        if (rows.length === 0) {
            return res.status(401).send(renderHTML('Error de Login', `<h2 class="error">❌ Credenciales Incorrectas</h2><p>Usuario no encontrado.</p><a href="/login.html">Volver a Intentar</a>`));
        }

        const user = rows[0];

        // 2. Comparar contraseña
        const passwordMatch = await bcrypt.compare(password, user.password_hash);

        if (passwordMatch) {
            // 3. Login exitoso
            req.session.isLoggedIn = true;
            req.session.user = nombre_usuario;
            req.session.tipo_usuario = user.tipo_usuario;
            res.redirect('/');
        } else {
            // Contraseña incorrecta
            res.status(401).send(renderHTML('Error de Login', `<h2 class="error">❌ Credenciales Incorrectas</h2><p>Contraseña inválida.</p><a href="/login.html">Volver a Intentar</a>`));
        }
    } catch (err) {
        console.error('Error en el login:', err);
        res.status(500).send(renderHTML('Error del Servidor', `<h2 class="error">❌ Error Interno</h2><p>Ocurrió un error al intentar iniciar sesión.</p>`));
    }
});

// Ruta de Logout
app.get('/logout', (req, res) => {
    req.session.destroy(err => {
        if (err) {
            return res.redirect('/');
        }
        res.clearCookie('connect.sid'); // Limpiar la cookie de sesión
        res.redirect('/');
    });
});

// ====================================================================
// RUTAS DE GESTIÓN DE PACIENTES (Médicos/Admin)
// ====================================================================

// 🩺 Ruta para registrar un nuevo paciente de Fisioterapia
app.post('/submit-data', requireLogin, allowRoles(['admin', 'medico']), async (req, res) => {
    const { name, age, heart_rate, diagnostico } = req.body;
    
    // Validación básica
    if (!name || !age || !heart_rate || !diagnostico) {
        return res.status(400).send(renderHTML('Error de Registro', `<h2 class="error">❌ Error de Datos</h2><p>Todos los campos son obligatorios.</p><a href="/">Volver</a>`));
    }
    
    // Validación de números (Mejora de seguridad: prevenir inyección de texto en campos numéricos)
    if (isNaN(parseInt(age)) || isNaN(parseInt(heart_rate))) {
        return res.status(400).send(renderHTML('Error de Registro', `<h2 class="error">❌ Error de Formato</h2><p>Edad y Frecuencia Cardiaca deben ser números.</p><a href="/">Volver</a>`));
    }

    const query = 'INSERT INTO pacientes (nombre, edad, frecuencia_cardiaca, diagnostico) VALUES (?, ?, ?, ?)';
    try {
        await db.query(query, [name, age, heart_rate, diagnostico]);
        res.send(renderHTML('Registro Exitoso', 
            `<h2 class="success">✅ Paciente Registrado</h2>
             <p>El paciente <strong>${name}</strong> ha sido guardado en la base de datos.</p>
             <a href="/">Volver</a>`
        ));
    } catch (err) {
        console.error('Error al insertar paciente:', err);
        res.status(500).send(renderHTML('Error BD', `<h2 class="error">❌ Error en la Base de Datos</h2><p>No se pudo registrar al paciente.</p><a href="/">Volver</a>`));
    }
});

// 🔎 Ruta de Búsqueda de Pacientes (Formulario Completo)
app.get('/buscar-pacientes', requireLogin, allowRoles(['admin', 'medico']), async (req, res) => {
    let { name_search, age_search } = req.query;
    let query = 'SELECT * FROM pacientes WHERE 1=1';
    let params = [];

    // **¡IMPORTANTE!** Solución de seguridad contra SQL Injection (Mejora sobre el código base)
    if (name_search) {
        query += ` AND nombre LIKE ?`;
        params.push(`%${name_search}%`);
    }
    if (age_search && !isNaN(parseInt(age_search))) {
        query += ' AND edad = ?';
        params.push(parseInt(age_search));
    }
    
    try {
        const [patients] = await db.query(query, params);
        
        let htmlContent = `
            <h2>Resultados de la Búsqueda</h2>
            <p>Se encontraron ${patients.length} pacientes.</p>`;

        if (patients.length > 0) {
            htmlContent += `
                <table>
                    <thead>
                        <tr>
                            <th>Nombre</th>
                            <th>Edad</th>
                            <th>Diagnóstico</th>
                            <th>FC (bpm)</th>
                        </tr>
                    </thead>
                    <tbody>`;
            patients.forEach(p => {
                htmlContent += `
                    <tr>
                        <td>${p.nombre}</td>
                        <td>${p.edad}</td>
                        <td>${p.diagnostico || 'N/A'}</td>
                        <td>${p.frecuencia_cardiaca}</td>
                    </tr>`;
            });
            htmlContent += `</tbody></table>`;
        } else {
            htmlContent += '<p>No se encontraron pacientes que coincidan con los criterios de búsqueda.</p>';
        }

        htmlContent += '<a href="/">Volver</a>';
        res.send(renderHTML('Resultados de Búsqueda', htmlContent));

    } catch (err) {
        console.error('Error al buscar pacientes:', err);
        res.status(500).send(renderHTML('Error BD', `<h2 class="error">❌ Error de Búsqueda</h2><p>No se pudo realizar la consulta en la base de datos.</p>`));
    }
});

// 🧬 Ruta de Búsqueda en Vivo (AJAX/Fetch)
app.get('/buscar-pacientes-live', requireLogin, allowRoles(['admin', 'medico']), async (req, res) => {
    const term = req.query.term || '';
    if (term.length < 1) {
        return res.json([]);
    }

    const query = 'SELECT nombre, edad, frecuencia_cardiaca, diagnostico FROM pacientes WHERE nombre LIKE ? LIMIT 10';
    
    try {
        const [patients] = await db.query(query, [`%${term}%`]);
        res.json(patients); // Devuelve JSON para el script del frontend
    } catch (err) {
        console.error('Error en búsqueda live:', err);
        res.status(500).json({ error: 'Error interno del servidor' });
    }
});

// 📉 Ruta para ordenar pacientes por Frecuencia Cardiaca
app.get('/ordenar-pacientes', requireLogin, allowRoles(['admin', 'medico']), async (req, res) => {
    const query = 'SELECT * FROM pacientes ORDER BY frecuencia_cardiaca DESC';
    
    try {
        const [patients] = await db.query(query);
        
        let htmlContent = `
            <h2>Pacientes Ordenados por Frecuencia Cardiaca (Mayor a Menor)</h2>`;

        if (patients.length > 0) {
            htmlContent += `
                <table>
                    <thead>
                        <tr>
                            <th>Nombre</th>
                            <th>Edad</th>
                            <th>Diagnóstico</th>
                            <th>FC (bpm)</th>
                        </tr>
                    </thead>
                    <tbody>`;
            patients.forEach(p => {
                htmlContent += `
                    <tr>
                        <td>${p.nombre}</td>
                        <td>${p.edad}</td>
                        <td>${p.diagnostico || 'N/A'}</td>
                        <td>${p.frecuencia_cardiaca}</td>
                    </tr>`;
            });
            htmlContent += `</tbody></table>`;
        } else {
            htmlContent += '<p>No hay pacientes registrados.</p>';
        }

        htmlContent += '<a href="/">Volver</a>';
        res.send(renderHTML('Pacientes Ordenados', htmlContent));

    } catch (err) {
        console.error('Error al ordenar pacientes:', err);
        res.status(500).send(renderHTML('Error BD', `<h2 class="error">❌ Error de Ordenamiento</h2><p>No se pudo realizar la consulta en la base de datos.</p>`));
    }
});
// 📋 Ruta para ver la lista completa de pacientes
app.get('/pacientes', requireLogin, allowRoles(['admin', 'medico']), async (req, res) => {
    try {
        const [patients] = await db.query('SELECT * FROM pacientes ORDER BY nombre ASC');
        
        let htmlContent = `
            <h2>Lista Completa de Pacientes Registrados</h2>
            <p>Se encontraron ${patients.length} expedientes.</p>`;

        if (patients.length > 0) {
            htmlContent += `
                <table>
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Nombre</th>
                            <th>Edad</th>
                            <th>Diagnóstico</th>
                            <th>FC (bpm)</th>
                            <th>Fecha Registro</th>
                        </tr>
                    </thead>
                    <tbody>`;
            patients.forEach(p => {
                // Formatear la fecha para que sea legible
                const fecha = new Date(p.fecha_registro).toLocaleDateString('es-ES', { 
                    year: 'numeric', month: 'short', day: 'numeric' 
                });
                
                htmlContent += `
                    <tr>
                        <td>${p.id}</td>
                        <td>${p.nombre}</td>
                        <td>${p.edad}</td>
                        <td>${p.diagnostico || 'N/A'}</td>
                        <td>${p.frecuencia_cardiaca}</td>
                        <td>${fecha}</td>
                    </tr>`;
            });
            htmlContent += `</tbody></table>`;
        } else {
            htmlContent += '<p>Aún no hay pacientes registrados en el sistema.</p>';
        }

        htmlContent += '<a href="/">Volver</a>';
        res.send(renderHTML('Lista de Pacientes', htmlContent));

    } catch (err) {
        console.error('Error al listar pacientes:', err);
        res.status(500).send(renderHTML('Error BD', `<h2 class="error">❌ Error de Consulta</h2><p>No se pudo obtener la lista de pacientes.</p>`));
    }
});
// 👤 Ruta para que el Administrador vea todos los usuarios registrados
app.get('/ver-usuarios', requireLogin, allowRoles(['admin']), async (req, res) => {
    try {
        // Seleccionamos todos los campos excepto el password_hash por seguridad
        const [users] = await db.query('SELECT id, nombre_usuario, tipo_usuario, fecha_registro FROM usuarios ORDER BY tipo_usuario DESC, nombre_usuario ASC');
        
        let htmlContent = `
            <h2>Panel de Gestión de Usuarios</h2>
            <p>Se encontraron ${users.length} cuentas en el sistema.</p>`;

        if (users.length > 0) {
            htmlContent += `
                <table>
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Nombre de Usuario</th>
                            <th>Rol</th>
                            <th>Fecha de Registro</th>
                        </tr>
                    </thead>
                    <tbody>`;
            users.forEach(u => {
                // Formatear la fecha para que sea legible
                const fecha = new Date(u.fecha_registro).toLocaleDateString('es-ES', { 
                    year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' 
                });
                
                // Resaltar el rol de administrador
                const rol_style = u.tipo_usuario === 'admin' ? 'font-weight: bold; color: #10156c;' : '';

                htmlContent += `
                    <tr>
                        <td>${u.id}</td>
                        <td>${u.nombre_usuario}</td>
                        <td style="${rol_style}">${u.tipo_usuario.toUpperCase()}</td>
                        <td>${fecha}</td>
                    </tr>`;
            });
            htmlContent += `</tbody></table>`;
        } else {
            htmlContent += '<p>No hay usuarios registrados en la base de datos.</p>';
        }

        htmlContent += '<a href="/">Volver</a>';
        res.send(renderHTML('Lista de Usuarios', htmlContent));

    } catch (err) {
        console.error('Error al listar usuarios:', err);
        res.status(500).send(renderHTML('Error BD', `<h2 class="error">❌ Error de Consulta</h2><p>No se pudo obtener la lista de usuarios.</p>`));
    }
});
// ====================================================================
// RUTAS DE GESTIÓN DE LOTES (Excel)
// ====================================================================

// ⬆️ Ruta de Importación de Pacientes (Excel)
app.post('/upload-pacientes', requireLogin, allowRoles(['admin', 'medico']), upload.single('archivoExcel'), async (req, res) => {
    if (!req.file) {
        return res.status(400).send(renderHTML('Error de Subida', `<h2 class="error">❌ Error de Archivo</h2><p>No se seleccionó ningún archivo.</p><a href="/">Volver</a>`));
    }

    const filePath = req.file.path;
    let recordsInserted = 0;
    let recordsFailed = 0;
    
    try {
        const workbook = xlsx.readFile(filePath);
        const sheetName = workbook.SheetNames[0];
        const worksheet = workbook.Sheets[sheetName];
        const data = xlsx.utils.sheet_to_json(worksheet);

        if (data.length === 0) {
            return res.status(400).send(renderHTML('Error de Datos', `<h2 class="error">❌ Archivo Vacío</h2><p>El archivo Excel no contiene datos.</p><a href="/">Volver</a>`));
        }

        // Estructura de la query para inserción masiva
        const query = 'INSERT INTO pacientes (nombre, edad, frecuencia_cardiaca, diagnostico) VALUES (?, ?, ?, ?)';
        
        for (const row of data) {
            const nombre = row.nombre;
            const edad = parseInt(row.edad);
            const frecuencia_cardiaca = parseInt(row.frecuencia_cardiaca);
            const diagnostico = row.diagnostico || 'Pendiente'; // Añadir diagnóstico

            if (nombre && !isNaN(edad) && !isNaN(frecuencia_cardiaca)) {
                try {
                    await db.query(query, [nombre, edad, frecuencia_cardiaca, diagnostico]);
                    recordsInserted++;
                } catch (dbErr) {
                    console.error('Error al insertar registro:', nombre, dbErr.message);
                    recordsFailed++;
                }
            } else {
                recordsFailed++;
            }
        }

        res.send(renderHTML('Importación Finalizada', 
            `<h2 class="success">✅ Importación de Lotes Exitosa</h2>
             <p>Registros Procesados: ${recordsInserted + recordsFailed}</p>
             <p class="success">Insertados con éxito: <strong>${recordsInserted}</strong></p>
             <p class="error">Fallidos/Ignorados: <strong>${recordsFailed}</strong> (Verificar formato de columnas)</p>
             <a href="/">Volver</a>`
        ));

    } catch (err) {
        console.error('Error durante la importación:', err);
        res.status(500).send(renderHTML('Error de Importación', `<h2 class="error">❌ Error Fatal</h2><p>Ocurrió un error al procesar el archivo Excel.</p><a href="/">Volver</a>`));
    } finally {
        // 🚨 MEJORA DE SEGURIDAD: Eliminar el archivo subido después de su uso.
        fs.unlink(filePath, (err) => {
            if (err) console.error('Error al eliminar archivo temporal:', err);
        });
    }
});

// ⬇️ Ruta de Exportación de Pacientes (Excel)
app.get('/download-pacientes', requireLogin, allowRoles(['admin', 'medico']), async (req, res) => {
    try {
        const [patients] = await db.query('SELECT nombre, edad, frecuencia_cardiaca, diagnostico FROM pacientes');
        
        if (patients.length === 0) {
            return res.status(404).send(renderHTML('Error de Exportación', `<h2 class="error">❌ Sin Datos</h2><p>No hay pacientes en la base de datos para exportar.</p><a href="/">Volver</a>`));
        }

        // Convertir resultados a formato de hoja de cálculo
        const ws = xlsx.utils.json_to_sheet(patients);
        const wb = xlsx.utils.book_new();
        xlsx.utils.book_append_sheet(wb, ws, "PacientesFisioterapia");
        
        // Crear archivo temporal
        const tempFileName = `Reporte_Pacientes_${Date.now()}.xlsx`;
        const tempPath = path.join(__dirname, 'uploads', tempFileName);
        xlsx.writeFile(wb, tempPath);

        // Enviar el archivo y luego eliminarlo
        res.download(tempPath, tempFileName, (err) => {
            if (err) {
                console.error('Error al descargar archivo:', err);
            }
            // Limpieza del archivo temporal después de la descarga
            fs.unlink(tempPath, (unlinkErr) => {
                if (unlinkErr) console.error('Error al limpiar archivo temporal:', unlinkErr);
            });
        });

    } catch (err) {
        console.error('Error al exportar pacientes:', err);
        res.status(500).send(renderHTML('Error BD', `<h2 class="error">❌ Error de Exportación</h2><p>No se pudieron recuperar los datos de la base de datos.</p><a href="/">Volver</a>`));
    }
});

// ====================================================================
// RUTAS DE GESTIÓN DE MÉDICOS (Admin)
// ====================================================================

// 🧑‍⚕️ Ruta para insertar un nuevo Médico
app.post('/insertar-medico', requireLogin, allowRoles(['admin']), async (req, res) => {
    const { medico_name, especialidad } = req.body;
    
    if (!medico_name || !especialidad) {
        return res.status(400).send(renderHTML('Error de Registro', `<h2 class="error">❌ Error de Datos</h2><p>Nombre y Especialidad son obligatorios.</p><a href="/">Volver</a>`));
    }

    const query = 'INSERT INTO medicos (nombre, especialidad) VALUES (?, ?)';
    try {
        await db.query(query, [medico_name, especialidad]);
        res.send(renderHTML('Registro de Médico Exitoso', 
            `<h2 class="success">✅ Médico Registrado</h2>
             <p>El médico <strong>${medico_name}</strong> ha sido agregado al sistema.</p>
             <a href="/">Volver</a>`
        ));
    } catch (err) {
        console.error('Error al insertar médico:', err);
        res.status(500).send(renderHTML('Error BD', `<h2 class="error">❌ Error en la Base de Datos</h2><p>No se pudo registrar al médico.</p><a href="/">Volver</a>`));
    }
});

// 📚 Ruta para ver Médicos Registrados
app.get('/medicos', requireLogin, allowRoles(['admin', 'medico']), async (req, res) => {
    try {
        const [medicos] = await db.query('SELECT nombre, especialidad FROM medicos ORDER BY nombre');
        
        let htmlContent = `
            <h2>Listado de Médicos/Fisioterapeutas Registrados</h2>`;

        if (medicos.length > 0) {
            htmlContent += `
                <table>
                    <thead>
                        <tr>
                            <th>Nombre</th>
                            <th>Especialidad</th>
                        </tr>
                    </thead>
                    <tbody>`;
            medicos.forEach(m => {
                htmlContent += `
                    <tr>
                        <td>${m.nombre}</td>
                        <td>${m.especialidad}</td>
                    </tr>`;
            });
            htmlContent += `</tbody></table>`;
        } else {
            htmlContent += '<p>No hay médicos/fisioterapeutas registrados.</p>';
        }

        htmlContent += '<a href="/">Volver</a>';
        res.send(renderHTML('Médicos Registrados', htmlContent));

    } catch (err) {
        console.error('Error al listar médicos:', err);
        res.status(500).send(renderHTML('Error BD', `<h2 class="error">❌ Error de Consulta</h2><p>No se pudo obtener la lista de médicos.</p>`));
    }
});

// ====================================================================
// RUTAS DE ACCESO PARA PACIENTES
// ====================================================================

// 👤 Ruta para que el Paciente vea sus propios datos (Asume que nombre_usuario es el nombre del paciente)
app.get('/ver-mis-datos', requireLogin, allowRoles(['paciente']), async (req, res) => {
    const pacienteNombre = req.session.user; // Usamos el nombre de usuario para buscar al paciente

    try {
        const [pacienteData] = await db.query('SELECT * FROM pacientes WHERE nombre = ?', [pacienteNombre]);

        let htmlContent;
        if (pacienteData.length > 0) {
            const data = pacienteData[0];
            htmlContent = `
                <h2>Expediente de ${data.nombre}</h2>
                <div class="card" style="text-align: left;">
                    <p><strong>Edad:</strong> ${data.edad}</p>
                    <p><strong>Diagnóstico Principal:</strong> ${data.diagnostico}</p>
                    <p><strong>Frecuencia Cardiaca (bpm):</strong> ${data.frecuencia_cardiaca}</p>
                    <p style="margin-top: 20px;">*Esta vista solo muestra la información inicial del expediente. Para detalles de evolución, consulte a su fisioterapeuta.</p>
                </div>`;
        } else {
            htmlContent = `
                <h2 class="error">⚠️ Datos No Encontrados</h2>
                <p>No se encontró ningún registro de paciente asociado a su usuario (<strong>${pacienteNombre}</strong>).</p>
                <p>Por favor, contacte a su centro de fisioterapia para vincular su cuenta.</p>`;
        }
        
        htmlContent += '<a href="/">Volver al Inicio</a>';
        res.send(renderHTML('Mis Datos', htmlContent));

    } catch (err) {
        console.error('Error al buscar datos del paciente:', err);
        res.status(500).send(renderHTML('Error BD', `<h2 class="error">❌ Error Interno</h2><p>Ocurrió un error al buscar su expediente.</p>`));
    }
});

// ====================================================================
// INICIO DEL SERVIDOR
// ====================================================================

// Ruta de manejo para el INDEX.HTML (sirve el archivo base)
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Manejo de error 404 (último middleware)
app.use((req, res, next) => {
    res.status(404).send(renderHTML('404 - No Encontrado', `
        <h1 style="color: #10156c;">404 - Página No Encontrada</h1>
        <p>La ruta solicitada no existe.</p>
        <a href="/">Volver al Inicio</a>
    `));
});

app.listen(port, () => {
    console.log(`Servidor de BioMedSystem (Fisioterapia) corriendo en http://localhost:${port}`);
    console.log('Rutas: /login.html, /registro.html, /');
});