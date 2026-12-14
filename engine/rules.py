"""Closed recorded-time guards for the three published investigation contracts."""
from dataclasses import dataclass

WINDOW=30_000_000

@dataclass(frozen=True)
class Guard:
    first: tuple
    second: tuple

    def logs(self,alarm_t):
        return (alarm_t+self.first[0],alarm_t+self.first[1])

    def network(self,log_t):
        return (log_t+self.second[0],log_t+self.second[1])

    def parent_bounds(self,network_t):
        return (network_t-self.second[1],network_t-self.second[0])

PAST=Guard((-WINDOW,0),(-WINDOW,0))
CONTEXT=Guard((-WINDOW,0),(-WINDOW,WINDOW))
FORWARD=Guard((0,WINDOW),(0,WINDOW))
REGISTRY={'past':PAST,'context':CONTEXT,'forward':FORWARD}
