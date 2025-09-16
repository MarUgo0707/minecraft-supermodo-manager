const express = require('express');
const bodyParser = require('body-parser');
const session = require('express-session');
const bcrypt = require("bcryptjs");
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();
const PORT = 3000;

// Configuration middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static('public'));

app.use(session({
  secret: 'minecraft-supermodo-secret-key',
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false, maxAge: 24 * 60 * 60 * 1000 } // 24h
}));

// Base de données SQLite
const db = new sqlite3.Database('./database.sqlite');

// Initialisation de la base de données
db.serialize(() => {
  // Table des utilisateurs
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  // Table des double comptes
  db.run(`CREATE TABLE IF NOT EXISTS double_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    pseudo1 TEXT NOT NULL,
    pseudo2 TEXT NOT NULL,
    type TEXT NOT NULL, -- 'freres' ou 'double'
    notes TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users (id)
  )`);

  // Table des statues
  db.run(`CREATE TABLE IF NOT EXISTS statues (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    pseudo_joueur TEXT NOT NULL,
    proprietaire_ob TEXT NOT NULL,
    x INTEGER NOT NULL,
    y INTEGER NOT NULL,
    z INTEGER NOT NULL,
    notes TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users (id)
  )`);

  // Table des sanctions/notes
  db.run(`CREATE TABLE IF NOT EXISTS sanctions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    pseudo TEXT NOT NULL,
    type TEXT NOT NULL, -- 'avertissement', 'mute', 'ban', 'note'
    description TEXT NOT NULL,
    duree TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users (id)
  )`);

  // Table des demandes spéciales
  db.run(`CREATE TABLE IF NOT EXISTS demandes_speciales (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    titre TEXT NOT NULL,
    description TEXT NOT NULL,
    statut TEXT DEFAULT 'en_attente', -- 'en_attente', 'en_cours', 'termine'
    priorite TEXT DEFAULT 'normale', -- 'basse', 'normale', 'haute'
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users (id)
  )`);
});

// Middleware d'authentification
const requireAuth = (req, res, next) => {
  if (req.session.userId) {
    next();
  } else {
    res.status(401).json({ error: 'Non authentifié' });
  }
};

// Routes d'authentification
app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ error: 'Nom d\'utilisateur et mot de passe requis' });
  }

  if (password.length < 6) {
    return res.status(400).json({ error: 'Le mot de passe doit contenir au moins 6 caractères' });
  }

  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    
    db.run('INSERT INTO users (username, password_hash) VALUES (?, ?)', 
      [username, hashedPassword], 
      function(err) {
        if (err) {
          if (err.code === 'SQLITE_CONSTRAINT') {
            return res.status(409).json({ error: 'Ce nom d\'utilisateur existe déjà' });
          }
          return res.status(500).json({ error: 'Erreur lors de l\'inscription' });
        }
        res.json({ message: 'Inscription réussie', userId: this.lastID });
      }
    );
  } catch (error) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ error: 'Nom d\'utilisateur et mot de passe requis' });
  }

  db.get('SELECT * FROM users WHERE username = ?', [username], async (err, user) => {
    if (err) {
      return res.status(500).json({ error: 'Erreur serveur' });
    }
    
    if (!user) {
      return res.status(401).json({ error: 'Nom d\'utilisateur ou mot de passe incorrect' });
    }

    try {
      const isValidPassword = await bcrypt.compare(password, user.password_hash);
      if (!isValidPassword) {
        return res.status(401).json({ error: 'Nom d\'utilisateur ou mot de passe incorrect' });
      }

      req.session.userId = user.id;
      req.session.username = user.username;
      res.json({ message: 'Connexion réussie', username: user.username });
    } catch (error) {
      res.status(500).json({ error: 'Erreur serveur' });
    }
  });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy();
  res.json({ message: 'Déconnexion réussie' });
});

app.get('/api/check-auth', (req, res) => {
  if (req.session.userId) {
    res.json({ authenticated: true, username: req.session.username });
  } else {
    res.json({ authenticated: false });
  }
});

// Routes pour les double comptes
app.get('/api/double-accounts', requireAuth, (req, res) => {
  db.all('SELECT * FROM double_accounts WHERE user_id = ? ORDER BY created_at DESC', 
    [req.session.userId], (err, rows) => {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de la récupération des données' });
      }
      res.json(rows);
    });
});

app.post('/api/double-accounts', requireAuth, (req, res) => {
  const { pseudo1, pseudo2, type, notes } = req.body;
  
  if (!pseudo1 || !pseudo2 || !type) {
    return res.status(400).json({ error: 'Tous les champs obligatoires doivent être remplis' });
  }

  db.run('INSERT INTO double_accounts (user_id, pseudo1, pseudo2, type, notes) VALUES (?, ?, ?, ?, ?)',
    [req.session.userId, pseudo1, pseudo2, type, notes || ''], function(err) {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de l\'ajout' });
      }
      res.json({ id: this.lastID, message: 'Double compte ajouté avec succès' });
    });
});

app.put('/api/double-accounts/:id', requireAuth, (req, res) => {
  const { pseudo1, pseudo2, type, notes } = req.body;
  const { id } = req.params;

  db.run('UPDATE double_accounts SET pseudo1 = ?, pseudo2 = ?, type = ?, notes = ? WHERE id = ? AND user_id = ?',
    [pseudo1, pseudo2, type, notes || '', id, req.session.userId], function(err) {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de la modification' });
      }
      if (this.changes === 0) {
        return res.status(404).json({ error: 'Entrée non trouvée' });
      }
      res.json({ message: 'Double compte modifié avec succès' });
    });
});

app.delete('/api/double-accounts/:id', requireAuth, (req, res) => {
  const { id } = req.params;
  
  db.run('DELETE FROM double_accounts WHERE id = ? AND user_id = ?', 
    [id, req.session.userId], function(err) {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de la suppression' });
      }
      if (this.changes === 0) {
        return res.status(404).json({ error: 'Entrée non trouvée' });
      }
      res.json({ message: 'Double compte supprimé avec succès' });
    });
});

// Routes pour les statues
app.get('/api/statues', requireAuth, (req, res) => {
  db.all('SELECT * FROM statues WHERE user_id = ? ORDER BY created_at DESC', 
    [req.session.userId], (err, rows) => {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de la récupération des données' });
      }
      res.json(rows);
    });
});

app.post('/api/statues', requireAuth, (req, res) => {
  const { pseudo_joueur, proprietaire_ob, x, y, z, notes } = req.body;
  
  if (!pseudo_joueur || !proprietaire_ob || x === undefined || y === undefined || z === undefined) {
    return res.status(400).json({ error: 'Tous les champs obligatoires doivent être remplis' });
  }

  db.run('INSERT INTO statues (user_id, pseudo_joueur, proprietaire_ob, x, y, z, notes) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [req.session.userId, pseudo_joueur, proprietaire_ob, parseInt(x), parseInt(y), parseInt(z), notes || ''], 
    function(err) {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de l\'ajout' });
      }
      res.json({ id: this.lastID, message: 'Statue ajoutée avec succès' });
    });
});

app.put('/api/statues/:id', requireAuth, (req, res) => {
  const { pseudo_joueur, proprietaire_ob, x, y, z, notes } = req.body;
  const { id } = req.params;

  db.run('UPDATE statues SET pseudo_joueur = ?, proprietaire_ob = ?, x = ?, y = ?, z = ?, notes = ? WHERE id = ? AND user_id = ?',
    [pseudo_joueur, proprietaire_ob, parseInt(x), parseInt(y), parseInt(z), notes || '', id, req.session.userId], 
    function(err) {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de la modification' });
      }
      if (this.changes === 0) {
        return res.status(404).json({ error: 'Entrée non trouvée' });
      }
      res.json({ message: 'Statue modifiée avec succès' });
    });
});

app.delete('/api/statues/:id', requireAuth, (req, res) => {
  const { id } = req.params;
  
  db.run('DELETE FROM statues WHERE id = ? AND user_id = ?', 
    [id, req.session.userId], function(err) {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de la suppression' });
      }
      if (this.changes === 0) {
        return res.status(404).json({ error: 'Entrée non trouvée' });
      }
      res.json({ message: 'Statue supprimée avec succès' });
    });
});

// Routes pour les sanctions
app.get('/api/sanctions', requireAuth, (req, res) => {
  db.all('SELECT * FROM sanctions WHERE user_id = ? ORDER BY created_at DESC', 
    [req.session.userId], (err, rows) => {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de la récupération des données' });
      }
      res.json(rows);
    });
});

app.post('/api/sanctions', requireAuth, (req, res) => {
  const { pseudo, type, description, duree } = req.body;
  
  if (!pseudo || !type || !description) {
    return res.status(400).json({ error: 'Tous les champs obligatoires doivent être remplis' });
  }

  db.run('INSERT INTO sanctions (user_id, pseudo, type, description, duree) VALUES (?, ?, ?, ?, ?)',
    [req.session.userId, pseudo, type, description, duree || ''], function(err) {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de l\'ajout' });
      }
      res.json({ id: this.lastID, message: 'Sanction/Note ajoutée avec succès' });
    });
});

app.delete('/api/sanctions/:id', requireAuth, (req, res) => {
  const { id } = req.params;
  
  db.run('DELETE FROM sanctions WHERE id = ? AND user_id = ?', 
    [id, req.session.userId], function(err) {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de la suppression' });
      }
      if (this.changes === 0) {
        return res.status(404).json({ error: 'Entrée non trouvée' });
      }
      res.json({ message: 'Sanction/Note supprimée avec succès' });
    });
});

// Routes pour les demandes spéciales
app.get('/api/demandes-speciales', requireAuth, (req, res) => {
  db.all('SELECT * FROM demandes_speciales WHERE user_id = ? ORDER BY created_at DESC', 
    [req.session.userId], (err, rows) => {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de la récupération des données' });
      }
      res.json(rows);
    });
});

app.post('/api/demandes-speciales', requireAuth, (req, res) => {
  const { titre, description, priorite } = req.body;
  
  if (!titre || !description) {
    return res.status(400).json({ error: 'Titre et description sont requis' });
  }

  db.run('INSERT INTO demandes_speciales (user_id, titre, description, priorite) VALUES (?, ?, ?, ?)',
    [req.session.userId, titre, description, priorite || 'normale'], function(err) {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de l\'ajout' });
      }
      res.json({ id: this.lastID, message: 'Demande spéciale ajoutée avec succès' });
    });
});

app.put('/api/demandes-speciales/:id', requireAuth, (req, res) => {
  const { statut } = req.body;
  const { id } = req.params;

  db.run('UPDATE demandes_speciales SET statut = ? WHERE id = ? AND user_id = ?',
    [statut, id, req.session.userId], function(err) {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de la modification' });
      }
      if (this.changes === 0) {
        return res.status(404).json({ error: 'Entrée non trouvée' });
      }
      res.json({ message: 'Statut modifié avec succès' });
    });
});

app.delete('/api/demandes-speciales/:id', requireAuth, (req, res) => {
  const { id } = req.params;
  
  db.run('DELETE FROM demandes_speciales WHERE id = ? AND user_id = ?', 
    [id, req.session.userId], function(err) {
      if (err) {
        return res.status(500).json({ error: 'Erreur lors de la suppression' });
      }
      if (this.changes === 0) {
        return res.status(404).json({ error: 'Entrée non trouvée' });
      }
      res.json({ message: 'Demande spéciale supprimée avec succès' });
    });
});

// Route de recherche globale
app.get('/api/search/:pseudo', requireAuth, (req, res) => {
  const { pseudo } = req.params;
  const userId = req.session.userId;
  const searchTerm = `%${pseudo}%`;

  const results = {
    double_accounts: [],
    statues: [],
    sanctions: []
  };

  let completedQueries = 0;
  const totalQueries = 3;

  const checkComplete = () => {
    completedQueries++;
    if (completedQueries === totalQueries) {
      res.json(results);
    }
  };

  // Recherche dans les double comptes
  db.all(`SELECT * FROM double_accounts WHERE user_id = ? AND (pseudo1 LIKE ? OR pseudo2 LIKE ?) ORDER BY created_at DESC`, 
    [userId, searchTerm, searchTerm], (err, rows) => {
      if (!err) results.double_accounts = rows;
      checkComplete();
    });

  // Recherche dans les statues
  db.all(`SELECT * FROM statues WHERE user_id = ? AND (pseudo_joueur LIKE ? OR proprietaire_ob LIKE ?) ORDER BY created_at DESC`, 
    [userId, searchTerm, searchTerm], (err, rows) => {
      if (!err) results.statues = rows;
      checkComplete();
    });

  // Recherche dans les sanctions
  db.all(`SELECT * FROM sanctions WHERE user_id = ? AND pseudo LIKE ? ORDER BY created_at DESC`, 
    [userId, searchTerm], (err, rows) => {
      if (!err) results.sanctions = rows;
      checkComplete();
    });
});

// Route pour servir la page principale
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Démarrage du serveur
app.listen(PORT, () => {
  console.log(`🚀 Serveur démarré sur http://localhost:${PORT}`);
  console.log(`📊 Base de données : database.sqlite`);
});

// Gestion propre de la fermeture
process.on('SIGINT', () => {
  console.log('\n🔄 Fermeture du serveur...');
  db.close((err) => {
    if (err) {
      console.error('❌ Erreur lors de la fermeture de la base de données:', err.message);
    } else {
      console.log('✅ Base de données fermée.');
    }
  });
  process.exit(0);
});