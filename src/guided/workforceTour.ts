import type { DriveStep } from 'driver.js';
import { guidedPathSteps, modeSwitchStep, startLabTour, tourButtonStep } from './shell/labTour.ts';
import type { LabMode } from './shell/guidedTypes.ts';
import { WORKFORCE_MISSIONS } from './workforceMissions.ts';

export const TOUR_STORAGE_KEY = 'workforce-identity.tour.seen';

const intro: DriveStep = {
  popover: {
    title: 'Lab orientation: just-in-time admin access',
    description:
      'You are the IAM lead at FinCore. You will remove always-on admin rights, cut off a stolen session, lock the backups and require two people for break-glass.'
  }
};

function stepsFor(mode: LabMode): DriveStep[] {
  const n = WORKFORCE_MISSIONS.length;
  if (mode === 'guided') return [intro, modeSwitchStep(n), ...guidedPathSteps(n), tourButtonStep];
  return [
    intro,
    modeSwitchStep(n),
    { element: '#tour-missions', popover: { title: 'Missions', description: 'Four compact cards. Click one to see its steps. Progress stays ticked once earned.' } },
    { element: '.wf-persona-tabs', popover: { title: 'People in the lab', description: 'Switch between Maya, Marcus and Alex and run their actions.' } },
    { element: '.wf-tabs', popover: { title: 'Okta ITP side', description: 'The security view: system log, policy switches, break-glass vault and CAEP session revocation.' } },
    { element: '.xray-drawer', popover: { title: 'X-Ray telemetry', description: 'Open this drawer to inspect the live HTTP spans behind every action.' } },
    tourButtonStep
  ];
}

export function startWorkforceTour(mode: LabMode): void {
  startLabTour(TOUR_STORAGE_KEY, stepsFor(mode));
}
