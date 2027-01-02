/// A map of at most `N` entries.
///
/// A search is linear: it looks at all `N` entries in the worst case.
///
/// A full map takes no new key; [`insert`](Self::insert) gives the key and the
/// value back.
#[derive(Debug)]
pub(crate) struct LinearMap<K, V, const N: usize> {
    entries: [Option<(K, V)>; N],
}

impl<K: Copy + PartialEq, V: Copy, const N: usize> LinearMap<K, V, N> {
    /// Creates an empty map.
    pub(crate) const fn new() -> Self {
        Self { entries: [None; N] }
    }

    /// The value of `key`, or `None` if `key` is not in the map.
    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries
            .iter_mut()
            .flatten()
            .find(|(existing, _)| existing == key)
            .map(|(_, value)| value)
    }

    /// Adds a key and its value to the map.
    ///
    /// Returns `Ok(None)` if `key` was not in the map. If it was, `value`
    /// replaces the value there, which is returned as `Ok(Some(_))`.
    ///
    /// # Errors
    ///
    /// Gives `key` and `value` back if `key` is not in the map and the map is
    /// full.
    pub(crate) fn insert(&mut self, key: K, value: V) -> Result<Option<V>, (K, V)> {
        // Not looking for a free entry first: a replacement needs none, so it must
        // not fail when the map is full.
        if let Some(existing) = self.get_mut(&key) {
            return Ok(Some(core::mem::replace(existing, value)));
        }
        match self.entries.iter_mut().find(|entry| entry.is_none()) {
            Some(entry) => {
                *entry = Some((key, value));
                Ok(None)
            }
            None => Err((key, value)),
        }
    }

    /// Whether [`insert`](Self::insert) fails for a key that is not in the map.
    pub(crate) fn is_full(&self) -> bool {
        self.entries.iter().all(Option::is_some)
    }

    /// Removes the entries for which `f` returns `false`.
    pub(crate) fn retain(&mut self, mut f: impl FnMut(&K, &mut V) -> bool) {
        for entry in &mut self.entries {
            // Not `if let ... && ...`: let chains do not compile on Rust 1.85, the
            // minimum supported version.
            let keep = match entry {
                Some((key, value)) => f(key, value),
                None => true,
            };
            if !keep {
                *entry = None;
            }
        }
    }

    /// The keys in the map with their values, in no particular order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries
            .iter()
            .flatten()
            .map(|(key, value)| (key, value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A map of capacity 2 with the values 10 for key 1 and 20 for key 2.
    fn full() -> LinearMap<u8, u16, 2> {
        let mut map = LinearMap::new();
        assert_eq!(map.insert(1, 10), Ok(None));
        assert_eq!(map.insert(2, 20), Ok(None));
        map
    }

    #[test]
    fn a_new_map_is_empty() {
        let mut map = LinearMap::<u8, u16, 2>::new();
        assert_eq!(map.iter().count(), 0);
        assert_eq!(map.get_mut(&1), None);
    }

    #[test]
    fn an_inserted_value_is_found_by_its_key() {
        let mut map = LinearMap::<u8, u16, 2>::new();
        assert_eq!(map.insert(1, 10), Ok(None));
        *map.get_mut(&1).unwrap() = 11;
        assert_eq!(map.get_mut(&1), Some(&mut 11));
        assert_eq!(map.get_mut(&2), None);
    }

    #[test]
    fn inserting_a_key_again_replaces_the_value() {
        let mut map = LinearMap::<u8, u16, 2>::new();
        assert_eq!(map.insert(1, 10), Ok(None));
        assert_eq!(map.insert(1, 11), Ok(Some(10)));
        assert_eq!(map.iter().count(), 1);
        assert_eq!(map.get_mut(&1), Some(&mut 11));
    }

    #[test]
    fn a_full_map_gives_a_new_key_and_its_value_back() {
        let mut map = full();
        assert_eq!(map.insert(3, 30), Err((3, 30)));
        assert!(map.iter().eq([(&1, &10), (&2, &20)]));
    }

    #[test]
    fn a_full_map_replaces_a_value() {
        let mut map = full();
        assert_eq!(map.insert(2, 21), Ok(Some(20)));
        assert_eq!(map.get_mut(&2), Some(&mut 21));
    }

    #[test]
    fn a_removed_entry_makes_room() {
        let mut map = full();
        map.retain(|key, _| *key != 1);
        assert_eq!(map.get_mut(&1), None);
        assert_eq!(map.insert(3, 30), Ok(None));
        assert!(map.iter().map(|(key, _)| *key).eq([3, 2]));
    }

    #[test]
    fn retain_can_change_the_values_it_keeps() {
        let mut map = full();
        map.retain(|_, value| {
            *value += 1;
            true
        });
        assert!(map.iter().eq([(&1, &11), (&2, &21)]));
    }

    #[test]
    fn a_map_of_capacity_zero_takes_no_key() {
        let mut map = LinearMap::<u8, u16, 0>::new();
        assert_eq!(map.insert(1, 10), Err((1, 10)));
    }
}
