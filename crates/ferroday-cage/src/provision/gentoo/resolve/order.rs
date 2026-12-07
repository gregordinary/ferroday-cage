//! The order a resolution's builds merge in ([`order`]): each after the chosen
//! builds it needs at run time, the same order every time, with each cycle of
//! the archive's runtime graph broken by a stable rule and reported.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use super::super::atom::Candidate;
use super::super::index::Record;

/// Puts the chosen builds in an order each can be merged in.
///
/// A topological sort over runtime dependencies alone, each build merging after
/// the chosen builds that answered its `RDEPEND` atoms, and the alternative of
/// each of its any-of groups that settled the group (`needs`). `PDEPEND` is
/// left out on purpose: it is what portage satisfies *after* a package is
/// merged, so it belongs to the closure and not to the order, and treating it
/// as an edge would manufacture cycles the archive deliberately avoids.
///
/// Of the builds ready to merge, the first in name order goes next, so the
/// order is the same every time.
///
/// Where a real cycle remains — Gentoo's runtime graph has them, and portage
/// breaks them too — it is broken once nothing else can merge, and only inside
/// a cycle that waits on nothing outside itself: the first of its packages in
/// name order goes next, ahead of what it needs from the rest of the cycle. An
/// edge a cycle does not hold is never broken, so a package that merely
/// depends on a cycle still merges after it.
///
/// A cycle is reported once, naming its members: the packages that depend on
/// each other, directly or through one another, which are the graph's strongly
/// connected components. The whole sort is linear in the closure and its
/// edges, apart from a heap's logarithm.
pub(super) fn order(
    chosen: Vec<Record>,
    mut needs: Vec<Vec<usize>>,
) -> (Vec<Record>, Vec<Vec<String>>) {
    let count = chosen.len();
    // Two atoms answered by one build are one edge.
    for edges in &mut needs {
        edges.sort_unstable();
        edges.dedup();
    }
    // Each build's place in name order, which is the order the heaps below
    // yield in. The sort is stable, so two builds of one name -- two slots --
    // keep the order they were chosen in.
    let mut by_name: Vec<usize> = (0..count).collect();
    by_name.sort_by(|a, b| chosen[*a].name().cmp(chosen[*b].name()));
    let mut rank = vec![0; count];
    for (place, &at) in by_name.iter().enumerate() {
        rank[at] = place;
    }

    let component = components(&needs);
    let components = component.iter().max().map_or(0, |last| last + 1);
    // Each component's members, in name order.
    let mut members: Vec<Vec<usize>> = vec![Vec::new(); components];
    for &at in &by_name {
        members[component[at]].push(at);
    }

    // What each build still waits on, split by whether the build it waits on
    // is in its own component, and what each component still waits on from
    // outside itself. A cycle may be broken only once that last reaches zero.
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); count];
    let mut inside = vec![0_usize; count];
    let mut outside = vec![0_usize; count];
    let mut waiting = vec![0_usize; components];
    for (at, edges) in needs.iter().enumerate() {
        for &needed in edges {
            dependents[needed].push(at);
            if component[needed] == component[at] {
                inside[at] += 1;
            } else {
                outside[at] += 1;
                waiting[component[at]] += 1;
            }
        }
    }
    let cyclic = |of: usize| members[of].len() > 1;

    // Both heaps hold places in name order, smallest first. `ready` holds the
    // builds waiting on nothing; `breakable` the members of cycles waiting on
    // nothing outside themselves, which may hold builds already merged.
    let mut ready: BinaryHeap<Reverse<usize>> = (0..count)
        .filter(|&at| needs[at].is_empty())
        .map(|at| Reverse(rank[at]))
        .collect();
    let mut breakable: BinaryHeap<Reverse<usize>> = (0..components)
        .filter(|&of| cyclic(of) && waiting[of] == 0)
        .flat_map(|of| members[of].iter().map(|&at| Reverse(rank[at])))
        .collect();

    let mut merged = Vec::with_capacity(count);
    let mut done = vec![false; count];
    let mut reported = vec![false; components];
    let mut cycles = Vec::new();
    while merged.len() < count {
        let next = match ready.pop() {
            Some(Reverse(place)) => by_name[place],
            None => {
                // Nothing is ready and something is left, so something left is
                // in a cycle. Of what is left, the components nothing outside
                // them holds back form at least one cycle -- a graph of
                // components has one waiting on no other -- and their members
                // are what `breakable` holds.
                let next = std::iter::from_fn(|| breakable.pop())
                    .map(|Reverse(place)| by_name[place])
                    .find(|&at| !done[at])
                    .expect("a cycle waiting on nothing outside itself remains");
                let of = component[next];
                if !reported[of] {
                    reported[of] = true;
                    cycles.push(members[of].iter().map(|&at| chosen[at].cpv()).collect());
                }
                next
            }
        };
        done[next] = true;
        merged.push(next);
        for &dependent in &dependents[next] {
            let of = component[dependent];
            if of == component[next] {
                inside[dependent] -= 1;
            } else {
                outside[dependent] -= 1;
                waiting[of] -= 1;
                if waiting[of] == 0 && cyclic(of) {
                    breakable.extend(members[of].iter().map(|&at| Reverse(rank[at])));
                }
            }
            // A member of a cycle broken ahead of it has merged already.
            if !done[dependent] && inside[dependent] == 0 && outside[dependent] == 0 {
                ready.push(Reverse(rank[dependent]));
            }
        }
    }
    let mut chosen: Vec<Option<Record>> = chosen.into_iter().map(Some).collect();
    (
        merged
            .into_iter()
            .filter_map(|at| chosen[at].take())
            .collect(),
        cycles,
    )
}

/// Each node's strongly connected component in the graph `needs` describes:
/// the sets in which every node reaches every other.
///
/// Tarjan's algorithm, with its recursion held in a stack of its own. The
/// depth it recurses to is the length of the longest dependency chain, which
/// an index nothing signs decides, and a chain long enough would overflow the
/// thread's stack, which aborts the process rather than failing the call.
///
/// Components are numbered from zero, in the order they are completed.
fn components(needs: &[Vec<usize>]) -> Vec<usize> {
    const UNSEEN: usize = usize::MAX;
    let count = needs.len();
    // When each node was first reached, and the earliest node still on the
    // stack it reaches.
    let mut reached = vec![UNSEEN; count];
    let mut low = vec![0; count];
    let mut on_stack = vec![false; count];
    let mut stack = Vec::new();
    let mut component = vec![UNSEEN; count];
    let mut next_reached = 0;
    let mut next_component = 0;
    // The walk's own call stack: a node, and how many of its edges it has
    // followed.
    let mut walk: Vec<(usize, usize)> = Vec::new();
    for start in 0..count {
        if reached[start] != UNSEEN {
            continue;
        }
        reached[start] = next_reached;
        low[start] = next_reached;
        next_reached += 1;
        stack.push(start);
        on_stack[start] = true;
        walk.push((start, 0));
        while let Some(&(node, followed)) = walk.last() {
            if let Some(&next) = needs[node].get(followed) {
                let top = walk.len() - 1;
                walk[top].1 += 1;
                if reached[next] == UNSEEN {
                    reached[next] = next_reached;
                    low[next] = next_reached;
                    next_reached += 1;
                    stack.push(next);
                    on_stack[next] = true;
                    walk.push((next, 0));
                } else if on_stack[next] {
                    low[node] = low[node].min(reached[next]);
                }
                continue;
            }
            walk.pop();
            if let Some(&(caller, _)) = walk.last() {
                low[caller] = low[caller].min(low[node]);
            }
            if low[node] == reached[node] {
                while let Some(member) = stack.pop() {
                    on_stack[member] = false;
                    component[member] = next_component;
                    if member == node {
                        break;
                    }
                }
                next_component += 1;
            }
        }
    }
    component
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chain_deeper_than_any_stack_is_ordered_without_recursing_down_it() {
        // The components are found by a walk whose depth is the chain's
        // length. Recursing down it would overflow the stack, which aborts the
        // process, so the walk keeps a stack of its own.
        const COUNT: usize = 1_000_000;
        let needs: Vec<Vec<usize>> = (0..COUNT)
            .map(|at| {
                if at + 1 < COUNT {
                    vec![at + 1]
                } else {
                    vec![0]
                }
            })
            .collect();
        let component = components(&needs);
        assert!(component.iter().all(|&of| of == component[0]), "one cycle");
        let chain: Vec<Vec<usize>> = (0..COUNT)
            .map(|at| {
                if at + 1 < COUNT {
                    vec![at + 1]
                } else {
                    Vec::new()
                }
            })
            .collect();
        let component = components(&chain);
        // Completed from the far end of the chain back.
        assert_eq!(component[COUNT - 1], 0);
        assert_eq!(component[0], COUNT - 1);
    }
}
