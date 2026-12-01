import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

import { initI18n } from './i18n';
import './styles/variables.css';
import './styles/base.css';
import './styles/components.css';
import './styles/animations.css';
import './styles/responsive.css';

import App from './App';

const container = document.getElementById('root');

if (container === null) {
  throw new Error('Pigeon Mail: missing #root container');
}

// Only the English bundle is in the entry chunk; the active language is a
// separate chunk (Gitea #21). Await it before the first render so the UI never
// paints in one language and then swaps to another.
//
// The render is hoisted into a function so a rejected init cannot white-screen
// the app: whatever happens, the app renders, and on success it renders once.
const root = createRoot(container);

function render(): void {
  root.render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}

void initI18n()
  .then(render)
  .catch(() => {
    // A failed bootstrap (chunk load, storage access) must not leave a blank
    // page: English is statically imported, so the fallback copy still works.
    render();
  });
