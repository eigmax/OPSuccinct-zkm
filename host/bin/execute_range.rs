//! Run the Metis range guest in the Ziren executor on heights of a Metis
//! history archive and check its public values against `metis_range::replay`.
//!
//! `execute-range [elf] [archive] [parent] [last]` replays `parent + 1..=last`,
//! from Genesis when `parent` is 0, else resumed after `parent` (the witness
//! of `parent + 1` must open the parent's L1 source leaf).
use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use metis_range::{RangeInput, archive::Archive, replay};
use std::path::PathBuf;
use zkm_core_executor::{Executor, Program};
use zkm_pcs::ZKMCoreOpts;

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "zkm_core_executor::syscalls::write=info".into()),
        )
        .init();
    let mut args = std::env::args().skip(1);
    let elf_path = args.next().unwrap_or_else(|| {
        "guest/range/target/mipsel-zkm-zkvm-elf/release/metis-range-program".into()
    });
    let archive_path: PathBuf = args
        .next()
        .unwrap_or_else(|| "crates/range/tests/data/source-history.tar.gz".into())
        .into();
    let parent: u64 = args.next().map_or(Ok(0), |a| a.parse())?;
    let last: u64 = args.next().map_or(Ok(5), |a| a.parse())?;
    anyhow::ensure!(parent < last, "parent < last");
    let elf = std::fs::read(&elf_path)?;

    let input = input(&archive_path, parent, last)?;
    let expected = replay(&input)?.public_values.abi_encode();

    let mut executor = Executor::new(Program::from(&elf)?, ZKMCoreOpts::default());
    executor.write_vecs(&[bincode::serialize(&input)?]);
    executor.run_fast()?;
    anyhow::ensure!(
        executor.state.public_values_stream == expected,
        "guest public values differ from metis_range::replay"
    );
    let bytes: usize = input.heights.iter().map(|h| h.record.len()).sum();
    println!(
        "heights {}..={last} ({} record bytes): public values match; cycles: {}",
        parent + 1,
        bytes,
        executor.state.global_clk
    );
    Ok(())
}

/// The range input of heights `parent + 1..=last` of the archive. The Batch
/// values (its ID, and the replay accumulator and obligations commitment
/// before the range) are arbitrary: the program commits them as given.
fn input(archive_path: &std::path::Path, parent: u64, last: u64) -> anyhow::Result<RangeInput> {
    let archive = Archive::open(archive_path)?;
    let mut heights = (parent + 1..=last)
        .map(|h| archive.height(h))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let start = if parent == 0 {
        archive.genesis()?
    } else {
        let (cursor, history) = archive.replay_to(parent)?;
        // A pending source's History is supplied again after a resume.
        if cursor.pending().is_some() && heights[0].history.is_none() {
            heights[0].history = history;
        }
        archive.start_after(parent, &cursor)?
    };
    Ok(RangeInput {
        config: archive.config()?,
        settlement_instance: B256::repeat_byte(0x11),
        settlement_profile: B256::repeat_byte(0x22),
        batch: B256::repeat_byte(0xba),
        accumulator_before: B256::repeat_byte(0xac),
        auth_before: B256::repeat_byte(0xab),
        start,
        heights,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The inputs this binary gives the guest replay natively, from Genesis
    /// and resumed after a height.
    #[test]
    fn archive_ranges_replay_natively() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../crates/range/tests/data/source-history.tar.gz");
        let whole = replay(&input(&path, 0, 5).unwrap()).unwrap().public_values;
        assert_eq!((whole.startHeight, whole.endHeight), (1, 5));
        assert_eq!(whole.authBefore, B256::repeat_byte(0xab));
        // After height 3 a source is pending, and the witness of height 4
        // opens the parent's L1 source leaf: the archive alone can resume
        // there. Elsewhere a resume needs the openings a node exports.
        let values = replay(&input(&path, 3, 5).unwrap()).unwrap().public_values;
        assert_eq!((values.startHeight, values.endHeight), (4, 5));
        assert_eq!(values.post, whole.post);
    }
}
