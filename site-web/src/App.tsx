import { useEffect } from 'react';

import { TrackedCta } from './components/TrackedCta';
import { track } from './lib/track';

export function App() {
  useEffect(() => {
    track('page_view');
  }, []);

  return (
    <main>
      <h1>Member Space</h1>
      <p>Book a visit or apply for membership.</p>
      <TrackedCta />
    </main>
  );
}
