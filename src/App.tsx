import React from 'react';
import { LabLeaseGuard } from '@c2pig/lab-shell';
import { WorkforceIdentityPage } from './pages/WorkforceIdentityPage.tsx';

export default function App(): React.ReactElement {
  return (
    <LabLeaseGuard
      labSlug="workforce-identity"
      labTitle="Workforce Identity & Zero Standing Privilege"
    >
      <WorkforceIdentityPage />
    </LabLeaseGuard>
  );
}
