const express = require('express');

const app = express();
app.get(['/api', 'users'].join('/'), (req, res) => res.send('ok'));

module.exports = app;
