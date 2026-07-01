// Additive in-process libFuzzer harness for parity-scale-codec.
//
// This mirrors the SAME defect-finding logic as upstream's honggfuzz harness
// (fuzzer/src/main.rs): the SCALE round-trip / decode oracle. For each fuzz input
// the first byte selects a type, and the remainder is decoded; for round-trip
// types we then re-encode and assert the re-encoding matches the consumed prefix
// (and that a decoded value re-decodes identically). Any decode-then-encode
// mismatch or the documented "can't decode after decode+encode" invariant panics
// exactly as upstream does. We depend on parity-scale-codec as a LIBRARY (it has
// a lib target) with the same features the honggfuzz crate uses; the upstream
// source is UNTOUCHED — this crate only CALLS it.
#![no_main]

use std::collections::{BTreeMap, BTreeSet, BinaryHeap, LinkedList, VecDeque};
use std::time::Duration;

use bitvec::{order::Msb0, vec::BitVec};
use libfuzzer_sys::fuzz_target;
use parity_scale_codec::{Compact, Decode, Encode};

/// Wrapper so BinaryHeap round-trips can be compared order-independently
/// (mirrors upstream fuzzer's BinaryHeapWrapper equality semantics).
#[derive(Encode, Decode, Debug, Clone)]
struct BinaryHeapWrapper(BinaryHeap<u32>);

impl PartialEq for BinaryHeapWrapper {
	fn eq(&self, other: &BinaryHeapWrapper) -> bool {
		self.0.clone().into_sorted_vec() == other.0.clone().into_sorted_vec()
	}
}

// The decode/round-trip macro, faithful to upstream fuzzer/src/main.rs.
macro_rules! fuzz_decoder {
	(
		$fuzz_flow:ident;
		$data:ident;
		$first:ty,
		$( $rest:ty, )*
	) => {
		fuzz_decoder! {
			@INTERNAL
			$fuzz_flow;
			$data;
			1u8;
			{ $first; 0u8 }
			$( $rest, )*
		}
	};
	(@INTERNAL
		$fuzz_flow:ident;
		$data:ident;
		$counter:expr;
		{ $( $parsed:ty; $index:expr ),* }
		$current:ty,
		$( $rest:ty, )*
	) => {
		fuzz_decoder! {
			@INTERNAL
			$fuzz_flow;
			$data;
			$counter + 1u8;
			{ $current; $counter $(, $parsed; $index )* }
			$( $rest, )*
		}
	};
	// round_trip flow arm.
	(@INTERNAL
		round_trip;
		$data:ident;
		$counter:expr;
		{ $( $parsed:ty; $index:expr ),* }
	) => {
		let num = $counter;
	$(
		if $data[0] % num == $index {
			let mut d = &$data[1..];
			let raw1 = d.clone();
			let maybe_obj = <$parsed>::decode(&mut d);

			match maybe_obj {
				Ok(obj) => {
					let mut d2: &[u8] = &obj.encode();
					let raw2 = d2.clone();
					let exp_obj = <$parsed>::decode(&mut d2);
					match exp_obj {
						Ok(obj2) => {
							if obj == obj2 {
								let raw1_trunc_to_obj_size = &raw1[..raw1.len()-d.len()];
								if raw1_trunc_to_obj_size != raw2 {
									println!("raw1 = {:?}", raw1);
									println!("d (leftover/undecoded data) = {:?}", d);
									println!("- Decoded data:");
									println!("raw1_trunc = {:?}", raw1_trunc_to_obj_size);
									println!("raw2 = {:?}", raw2);
									println!("- Encoded objects:");
									println!("obj1 = '{:?}'", obj);
									println!("obj2 = '{:?}'", obj2);
									println!("Type: {}", std::any::type_name::<$parsed>());
									panic!("raw1 != raw2");
								}
								return
							} else {
								panic!("obj != obj2; obj={:?}, obj2={:?}", obj, obj2);
							}
						}
						Err(e) => panic!("Shouldn't happen: can't .decode() after .decode().encode(): {}", e),
					}
				}
				Err(_) => return
			}
		}
	)*
	};
	// only_decode flow arm.
	(@INTERNAL
		only_decode;
		$data:ident;
		$counter:expr;
		{ $( $parsed:ty; $index:expr ),* }
	) => {
		let num = $counter;
		$(
			if $data[0] % num == $index {
				// Check that decode doesn't panic
				let _ = <$parsed>::decode(&mut &$data[1..]);
				return
			}
		)*
	};
	// round_trip_sorted flow arm.
	(@INTERNAL
		round_trip_sorted;
		$data:ident;
		$counter:expr;
		{ $( $parsed:ty; $index:expr ),* }
	) => {
		let num = $counter;
	$(
		if $data[0] % num == $index {
			let mut d = &$data[1..];
			let raw1 = &d.clone();

			let maybe_obj = <$parsed>::decode(&mut d);
			match maybe_obj {
				Ok(obj) => {
					let d2 = obj.encode();
					let mut raw2 = d2.clone();
					raw2.sort();
					let exp_obj = <$parsed>::decode(&mut &d2[..]);
					match exp_obj {
						Ok(obj2) => {
							if obj == obj2 {
								let mut raw1_trunc_to_obj_size = Vec::from(&raw1[..raw1.len() - d.len()]);
								raw1_trunc_to_obj_size.sort();
								if raw1_trunc_to_obj_size != raw2 {
									println!("raw1 = {:?}", raw1);
									println!("d (leftover/undecoded data) = {:?}", d);
									println!("- Decoded data:");
									println!("raw1_trunc = {:?}", raw1_trunc_to_obj_size);
									println!("raw2 = {:?}", raw2);
									println!("- Encoded objects:");
									println!("obj1 = '{:?}'", obj);
									println!("obj2 = '{:?}'", obj2);
									println!("Type: {}", std::any::type_name::<$parsed>());
									panic!("raw1 != raw2");
								}
								return
							}
							panic!("obj != obj2; obj={:?}, obj2={:?}", obj, obj2);
						},
						Err(e) => panic!("Shouldn't happen: can't .decode() after .decode().encode(): {}", e),
					}
				}
				Err(_) => return,
			}
		}
	)*
	};
}

fn fuzz_decode(data: &[u8]) {
	// Types for which we apply the "round_trip" method.
	fuzz_decoder! {
		round_trip;
		data;
		u8,
		u16,
		u32,
		u64,
		u128,
		Compact<u8>,
		Compact<u16>,
		Compact<u32>,
		Compact<u64>,
		Compact<u128>,
		String,
		Vec<u8>,
		Vec<Vec<u8>>,
		Option<Vec<u8>>,
		Vec<u32>,
		LinkedList<u8>,
		VecDeque<u8>,
		BitVec<u8, Msb0>,
		BitVec<u32, Msb0>,
		Duration,
	};
	// Types for which we apply the "sorted" method.
	fuzz_decoder! {
		round_trip_sorted;
		data;
		BinaryHeapWrapper,
	};
	// Types for which we only wish to decode.
	fuzz_decoder! {
		only_decode;
		data;
		BTreeMap<String, Vec<u8>>,
		BTreeMap<u8, u8>,
		BTreeSet<u32>,
	};
}

fuzz_target!(|data: &[u8]| {
	// The decoder indexes data[0] to select a type; skip empty inputs.
	if data.is_empty() {
		return;
	}
	fuzz_decode(data);
});
