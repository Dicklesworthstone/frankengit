import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App.tsx';

const container = document.getElementById('root');
if (!container) {
  throw new Error('Missing #root mount container.');
}

createRoot(container).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
