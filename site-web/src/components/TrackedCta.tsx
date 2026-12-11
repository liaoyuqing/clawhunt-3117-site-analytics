import { Button } from 'tdesign-react';

import { track } from '../lib/track';

export function TrackedCta() {
  return (
    <Button theme="primary" onClick={() => track('cta_click', { cta: 'book-visit' })}>
      Book a visit
    </Button>
  );
}
