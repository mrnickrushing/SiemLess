// Lets node load the app's TypeScript with the compiler that is installed anyway.
import { register } from 'node:module';
register('./loader.mjs', import.meta.url);
