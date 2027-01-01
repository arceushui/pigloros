"""The speech rules as a Tick-by-Tick model, written from the decision text.

It is the oracle of the speech vectors and shares no code with the plugin.
"""
import random
from collections import namedtuple

Act = namedtuple("Act", "c n actor target kind topic names")
START = ("greet", "ask", "tell", "offer")
SPEECH = START + ("accept", "refuse")


class Town:
    def __init__(self, residents, topics, w=4, d=1, K=10, W=60, cap=3, Q=10):
        self.res, self.topics = residents, topics
        self.w, self.d, self.K, self.W, self.cap, self.Q = w, d, K, W, cap, Q
        self.acts = []          # committed, in commit order
        self.pending = []       # (T_c, n, actor, target, kind, topic, names)
        self.drops = []

    # ---- helpers over committed history before Tick T (T = commit Ticks < T)
    def between(self, T, x=None, y=None, kinds=None):
        return [a for a in self.acts if a.c < T and (x is None or a.actor == x)
                and (y is None or a.target == y) and (kinds is None or a.kind in kinds)]

    def last_leave(self, T, x, y):
        l = self.between(T, x, y, ("leave",))
        return l[-1].c if l else None

    def goodbye(self, T, x, y):
        """the Tick of the latest leave between the two, whoever said it, or -1"""
        return max((a.c for a in self.either(T, x, y) if a.kind == "leave"), default=-1)

    def either(self, T, x, y):
        return self.between(T, x, y) + self.between(T, y, x)

    def closed(self, T, x, y, a):
        """a leave passed between x and y at or after a"""
        return any(v is not None and v >= a for v in (self.last_leave(T, x, y), self.last_leave(T, y, x)))

    def answered(self, T, r, x, item):
        """r has committed an answer that covers ask/offer `item` of x"""
        return any(z.c > item.c and z.names[1] == item.kind and z.topic == item.topic
                   for z in self.between(T, r, x, ("accept", "refuse")))

    def open_item(self, T, r, x, topic, kind):
        items = [a for a in self.between(T, x, r, (kind,)) if a.topic == topic]
        if not items:
            return None
        it = items[-1]
        if self.closed(T, r, x, it.c) or self.answered(T, r, x, it):
            return None
        if it.c >= T - self.w:
            return it
        other = "offer" if kind == "ask" else "ask"
        for z in self.between(T, r, x, ("accept", "refuse")):
            if z.topic == topic and z.names[1] == other and z.c >= T - self.w \
                    and it.c < z.names[0] <= it.c + self.w:
                return it
        return None

    def greeted_since(self, T, r, x, t):
        return any(a.c >= t for a in self.between(T, r, x, ("greet",)))

    def open_greet(self, T, r, x):
        g = [a for a in self.between(T, x, r, ("greet",)) if a.names is None]
        if not g:
            return None
        g = g[-1]
        if g.c >= T - self.w and not self.closed(T, r, x, g.c) and not self.greeted_since(T, r, x, g.c - self.d):
            return g
        return None

    def left_since(self, T, r, y, t):
        return any(a.c >= t for a in self.between(T, r, y, ("leave",)))

    def open_bye(self, T, r, y):
        b = [a for a in self.between(T, y, r, ("leave",)) if a.names is None]
        if not b:
            return None
        b = b[-1]
        if b.c < T - self.w or self.left_since(T, r, y, b.c - self.d):
            return None
        if any(a.kind != "leave" and a.n > b.c for a in self.between(T, y, r)):
            return None
        return b

    def awaiting(self, T, r, x, topic, kind):
        """r's ask/offer to x is open, or unanswered and waiting behind the other, which is open"""
        if self.open_item(T, x, r, topic, kind):
            return True
        mine = [a for a in self.between(T, r, x, (kind,)) if a.topic == topic]
        if not mine:
            return False
        it = mine[-1]
        if self.closed(T, x, r, it.c) or self.answered(T, x, r, it):
            return False
        o = self.open_item(T, x, r, topic, "offer" if kind == "ask" else "ask")
        return bool(o) and it.c < o.c <= it.c + self.w

    def was_awaiting(self, T, r, x, topic, kind):
        """awaiting its answer at some Tick from T-d to T"""
        return any(self.awaiting(t, r, x, topic, kind) for t in range(max(0, T - self.d), T + 1))

    def unsettled(self, T, r, x, topic, kind):
        """r's latest ask/offer to x is neither answered nor closed by a leave"""
        mine = [a for a in self.between(T, r, x, (kind,)) if a.topic == topic]
        return bool(mine) and not self.closed(T, x, r, mine[-1].c) and not self.answered(T, x, r, mine[-1])

    def waiting(self, T, r, x):
        return any(self.unsettled(T, r, x, p, k) and self.was_awaiting(T, r, x, p, k)
                   for p in self.topics for k in ("ask", "offer"))

    def gave_up(self, T, r, x):
        """an unanswered ask or offer since the last goodbye awaited at a Tick from T-d-w to T-d-1"""
        left = self.goodbye(T, r, x)
        for p in self.topics:
            for kind in ("ask", "offer"):
                for t in range(max(0, T - self.d - self.w), max(0, T - self.d)):
                    mine = [a for a in self.between(t, r, x, (kind,)) if a.topic == p]
                    if mine and mine[-1].c > left and not self.answered(T, x, r, mine[-1]) \
                            and self.awaiting(t, r, x, p, kind):
                        return True
        return False

    def talk_to_end(self, T, r, x):
        left = self.goodbye(T, r, x)
        mine = [a.c for a in self.between(T, r, x, SPEECH) if a.c > left]
        theirs = [a.c for a in self.between(T, x, r, SPEECH) if a.c > left]
        if not mine or not theirs:
            return False
        p, q = mine[-1], theirs[-1]
        lately = max(p, q) >= T - self.w and abs(p - q) <= self.w + self.d
        return lately or self.gave_up(T, r, x)

    def apart(self, T, r, x):
        """no answer awaited, and nothing passed for Q Ticks or a goodbye came last"""
        if self.waiting(T, r, x):
            return False
        both = self.either(T, r, x)
        recent = [a for a in both if a.c >= T - self.Q]
        if not recent:
            return True
        byes = [a.c for a in recent if a.kind == "leave"]
        return bool(byes) and not any(a.kind != "leave" and a.c > max(byes) for a in both)

    def overtaken(self, T, r, x, kind, n):
        """something said from the request Tick n on leaves a starting act no place"""
        return any(a.c >= n and (a.kind == "leave" or (kind == "greet" and a.kind != "greet"))
                   for a in self.either(T, r, x))

    def said_lately(self, T, r, x, kind, topic):
        """the same thing (kind, target, topic) said, or answered, in the last w+d Ticks"""
        since = T - self.w - self.d
        if any(a.c >= since and a.kind == kind and a.topic == topic for a in self.between(T, r, x)):
            return True
        if kind == "greet":
            return any(z.c >= since and z.names for z in self.between(T, x, r, ("greet",)))
        if kind in ("ask", "offer") and self.was_awaiting(T, r, x, topic, kind):
            return True
        return any(z.c >= since and z.names[1] == kind and z.topic == topic
                   for z in self.between(T, x, r, ("accept", "refuse")))

    def holding_back(self, T, x, y):
        L = self.goodbye(T, x, y)
        if L < 0 or T - L > max(self.K, self.w):
            return False
        return not any(a.n > L for a in self.between(T, y, x, SPEECH))

    def capped(self, T, x, y, extra=0):
        n = sum(1 for a in self.between(T, x, y, START) if a.c >= T - self.W + 1 and a.names is None)
        return n + extra >= self.cap

    # ---- catalogue
    def catalogue(self, T, r):
        out = [("wait",)]
        for x in self.res:
            if x == r:
                continue
            block = self.capped(T, r, x) or self.holding_back(T, r, x)
            g = self.open_greet(T, r, x)
            bye = self.open_bye(T, r, x)
            # a greeting and a goodbye carry no topic
            if g:
                out.append(("greet", x, None, (g.c, "greet")))
            elif not block and not self.said_lately(T, r, x, "greet", None) and self.apart(T, r, x):
                out.append(("greet", x, None, None))
            if bye:
                out.append(("leave", x, None, (bye.c, "leave")))
            elif not self.waiting(T, r, x) and self.talk_to_end(T, r, x):
                out.append(("leave", x, None, None))
            for p in self.topics:
                opens = [i for i in (self.open_item(T, r, x, p, "ask"), self.open_item(T, r, x, p, "offer")) if i]
                if opens:
                    it = max(opens, key=lambda a: a.c)
                    out += [("accept", x, p, (it.c, it.kind)), ("refuse", x, p, (it.c, it.kind))]
                if not block:
                    out += [(k, x, p, None) for k in ("ask", "tell", "offer")
                            if not self.said_lately(T, r, x, k, p)]
        return out

    # ---- commit at Tick T
    def commit(self, T):
        due = sorted([q for q in self.pending if q[0] == T], key=lambda q: str(q[2]))
        # the checks read earlier Ticks only, so the order inside a Tick cannot matter
        before = (list(self.acts), list(self.drops), list(self.pending))
        self._commit(T, due[::-1])
        reverse = sorted(map(repr, self.acts))
        self.acts, self.drops, self.pending = before
        self._commit(T, due)
        assert sorted(map(repr, self.acts)) == reverse, ("slot order decided", T)

    def _commit(self, T, due):
        self.pending = [q for q in self.pending if q[0] != T]
        for _, n, r, x, kind, topic, names in due:
            ok = True
            if kind in ("accept", "refuse"):
                a, k = names
                item = next(i for i in self.between(T, x, r, (k,)) if i.c == a)
                ok = not self.answered(T, r, x, item) and not self.closed(T, r, x, a)
            elif kind == "greet" and names:
                ok = not self.greeted_since(T, r, x, names[0] - self.d) and not self.closed(T, r, x, names[0])
            elif kind == "leave" and names:
                ok = not self.left_since(T, r, x, names[0] - self.d) \
                    and not any(a.kind != "leave" and a.n > names[0] for a in self.between(T, x, r))
            elif kind == "leave":
                ok = not self.left_since(T, r, x, n) and not self.waiting(T, r, x)
            else:
                ok = not self.said_lately(T, r, x, kind, topic) and not self.overtaken(T, r, x, kind, n)
                ok = ok and not self.holding_back(T, r, x) and not self.capped(T, r, x)
            if ok:
                self.acts.append(Act(T, n, r, x, kind, topic, names))
            else:
                self.drops.append((T, n, r, x, kind, topic, names))

    def step(self, T, choose):
        self.commit(T)
        for r in self.res:
            cat = self.catalogue(T, r)
            c = choose(T, r, cat)
            if c and c[0] != "wait":
                assert c in cat, (T, r, c)
                self.pending.append((T + self.d, T, r, c[1], c[0], c[2], c[3]))


# ---- invariants
def check(town):
    d = town.d
    acts = town.acts
    for i, a in enumerate(acts):
        for b in acts[i + 1:]:
            same = (a.actor, a.target) == (b.actor, b.target)
            if same and a.kind == b.kind and a.names is None and b.names is None and a.kind != "leave" \
                    and a.topic == b.topic:
                assert b.c - a.c > town.w + d, ("the same said again too soon", d, a, b)
                for z in acts:
                    if (z.actor, z.target) == (a.target, a.actor) and z.names and z.c < b.c and z.c >= a.c \
                            and (z.kind == "greet" == a.kind or z.kind in ("accept", "refuse") and z.names[1] == a.kind and z.topic == a.topic):
                        assert b.c - z.c > town.w + d, ("asked again right after the answer", d, a, z, b)
            if same and a.kind == b.kind == "leave":
                mid = [m for m in acts if a.c < m.c < b.c or (a.c < m.c <= b.c and m is not b)]
                me = any(m.kind != "leave" and (m.actor, m.target) == (a.actor, a.target) and a.c < m.c < b.c for m in acts)
                they = any(m.kind != "leave" and (m.actor, m.target) == (a.target, a.actor) and a.c < m.c < b.c for m in acts)
                # a return of the other's NEW goodbye is the only other way to say it again
                assert me and they or (b.names is not None and any(
                    m.kind == "leave" and m.actor == a.target and m.target == a.actor and m.c == b.names[0] > a.c
                    for m in acts)), ("goodbye repeated", d, a, b)
        if a.kind in ("accept", "refuse"):
            assert sum(1 for z in acts if z.kind in ("accept", "refuse") and (z.actor, z.target, z.topic) == (a.actor, a.target, a.topic) and z.names == a.names) == 1
        if a.names and a.kind == "greet":
            assert sum(1 for z in acts if z.kind == "greet" and (z.actor, z.target) == (a.actor, a.target) and z.names == a.names) == 1
        if a.kind == "leave" and a.names:
            named = next(m for m in acts if m.kind == "leave" and m.actor == a.target and m.target == a.actor and m.c == a.names[0])
            assert named.names is None, "a return was returned"
