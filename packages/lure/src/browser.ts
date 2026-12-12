// <script src=".../lure.min.js" data-base="https://decoy.example.com" defer></script>
import { injectLure, optionsFromScript } from './lure.js';

const opts = optionsFromScript(document.currentScript);
const run = () => void injectLure(document, opts);
if (document.body) run();
else document.addEventListener('DOMContentLoaded', run, { once: true });
