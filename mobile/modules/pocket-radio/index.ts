import { requireOptionalNativeModule } from 'expo';

type Radio = {
  /** Finds the radio, pairs if needed, scans, and answers with every message it sent (base64). Rejects with a code: off, denied, missing, pair, lost, slow, busy. */
  scan(round: number): Promise<string[]>;
  cancel(): void;
  addListener(name: 'step', f: (e: { what: string }) => void): { remove(): void };
};
/** Missing in builds from before the pocket radio. */
export default requireOptionalNativeModule<Radio>('PocketRadio');
