const https = require('https');

const agent = new https.Agent({ ciphers: 'HIGH:!aNULL:!MD5' });

module.exports = agent;
