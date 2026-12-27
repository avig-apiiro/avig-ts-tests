const { DataTypes, Sequelize } = require('sequelize');

const sequelize = new Sequelize('sqlite::memory:');

const AuditLog = sequelize.define(['audit', 'log'].join('_'), {
  message: { type: DataTypes.STRING },
});

module.exports = AuditLog;
