'use strict';
// Vercel entry point. vercel.json rewrites every request here; server.js owns the routing.
module.exports = require('../server.js').handler;
