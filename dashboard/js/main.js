import { api } from './api.js';
import { startDashboard } from './app.js';

startDashboard({ root: document.getElementById('app'), api });
