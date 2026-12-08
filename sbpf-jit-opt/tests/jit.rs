#![allow(clippy::literal_string_with_formatting_args)]
#![cfg(all(test, target_arch = "x86_64", not(target_os = "windows")))]

use byteorder::{ByteOrder, LittleEndian};
use solana_sbpf::{
    disassembler::disassemble_instruction,
    ebpf,
    elf::Executable,
    error::EbpfError,
    jit::{
        MACHINE_CODE_PER_INSTRUCTION_METER_CHECKPOINT, MAX_EMPTY_PROGRAM_MACHINE_CODE_LENGTH,
        MAX_MACHINE_CODE_LENGTH_PER_INSTRUCTION,
    },
    program::{BuiltinFunctionDefinition, BuiltinProgram, FunctionRegistry, SBPFVersion},
    static_analysis::CfgNode,
    test_syscalls,
    test_utils::TestContextObject,
    vm::Config,
};
use std::{collections::BTreeMap, sync::Arc};

fn create_mockup_executable(config: Config, program: &[u8]) -> Executable<TestContextObject> {
    let sbpf_version = *config.enabled_sbpf_versions.end();
    let mut loader = BuiltinProgram::new_loader(config);
    test_syscalls::SyscallGatherBytes::register(&mut loader, "gather_bytes").unwrap();
    let mut function_registry = FunctionRegistry::default();
    function_registry
        .register_function(8, *b"function_foo", 8)
        .unwrap();
    Executable::<TestContextObject>::from_text_bytes(
        program,
        Arc::new(loader),
        sbpf_version,
        function_registry,
    )
    .unwrap()
}

#[test]
fn test_code_length_estimate() {
    const INSTRUCTION_COUNT: usize = 256;
    let mut prog = vec![0; ebpf::INSN_SIZE * INSTRUCTION_COUNT];
    for pc in 0..INSTRUCTION_COUNT {
        prog[pc * ebpf::INSN_SIZE] = ebpf::ADD64_IMM;
    }

    let mut empty_program_machine_code_length_per_version = [0; SBPFVersion::ALL.len()];
    for &sbpf_version in SBPFVersion::ALL {
        let empty_program_machine_code_length = {
            let config = Config {
                noop_instruction_rate: 0,
                enabled_sbpf_versions: sbpf_version..=sbpf_version,
                ..Config::default()
            };
            let executable = create_mockup_executable(config, &prog[0..0]);
            Executable::<TestContextObject>::jit_compile(&executable).unwrap();
            executable
                .get_compiled_program()
                .as_ref()
                .unwrap()
                .machine_code_length()
        };
        assert!(empty_program_machine_code_length <= MAX_EMPTY_PROGRAM_MACHINE_CODE_LENGTH);
        empty_program_machine_code_length_per_version[sbpf_version as usize] =
            empty_program_machine_code_length;
    }

    let mut instruction_meter_checkpoint_machine_code_length = [0; 2];
    for (index, machine_code_length) in instruction_meter_checkpoint_machine_code_length
        .iter_mut()
        .enumerate()
    {
        let config = Config {
            instruction_meter_checkpoint_distance: index * INSTRUCTION_COUNT * 2,
            noop_instruction_rate: 0,
            enabled_sbpf_versions: SBPFVersion::V0..=SBPFVersion::V0,
            ..Config::default()
        };
        let executable = create_mockup_executable(config, &prog);
        Executable::<TestContextObject>::jit_compile(&executable).unwrap();
        *machine_code_length = (executable
            .get_compiled_program()
            .as_ref()
            .unwrap()
            .machine_code_length()
            - empty_program_machine_code_length_per_version[0])
            / INSTRUCTION_COUNT;
    }
    let instruction_meter_checkpoint_machine_code_length =
        instruction_meter_checkpoint_machine_code_length[0]
            - instruction_meter_checkpoint_machine_code_length[1];
    assert!(
        instruction_meter_checkpoint_machine_code_length
            <= MACHINE_CODE_PER_INSTRUCTION_METER_CHECKPOINT
    );

    let mut cfg_nodes = BTreeMap::new();
    cfg_nodes.insert(
        8,
        CfgNode {
            label: std::string::String::from("label"),
            ..CfgNode::default()
        },
    );

    for &sbpf_version in SBPFVersion::ALL {
        println!("opcode;machine_code_length_per_instruction;assembly");
        let empty_program_machine_code_length =
            empty_program_machine_code_length_per_version[sbpf_version as usize];

        for mut opcode in 0x00..=0xFF {
            let (registers, immediate) = match opcode {
                0x85 => (0x00, Some(8)),
                0x8D => (0x88, Some(0)),
                0xE5 => {
                    // Put external function calls on a separate loop iteration
                    opcode = 0x85;
                    (0x00, Some(0x91020CDD))
                }
                0xF5 => {
                    // Put invalid function calls on a separate loop iteration
                    opcode = 0x85;
                    (0x00, Some(0x91020CD0))
                }
                0xD4 | 0xDC => (0x88, Some(16)),
                _ => (0x88, Some(0x11223344)),
            };
            for pc in 0..INSTRUCTION_COUNT {
                prog[pc * ebpf::INSN_SIZE] = opcode;
                prog[pc * ebpf::INSN_SIZE + 1] = registers;
                let offset = 7_u16.wrapping_sub(pc as u16);
                LittleEndian::write_u16(&mut prog[pc * ebpf::INSN_SIZE + 2..], offset);
                let immediate = immediate.unwrap_or_else(|| 7_u32.wrapping_sub(pc as u32));
                LittleEndian::write_u32(&mut prog[pc * ebpf::INSN_SIZE + 4..], immediate);
            }
            let config = Config {
                noop_instruction_rate: 0,
                enabled_sbpf_versions: sbpf_version..=sbpf_version,
                ..Config::default()
            };
            let executable = create_mockup_executable(config, &prog);
            let result = Executable::<TestContextObject>::jit_compile(&executable);
            if let Err(err) = result {
                assert!(matches!(err, EbpfError::UnsupportedInstruction));
                continue;
            }
            let machine_code_length = executable
                .get_compiled_program()
                .as_ref()
                .unwrap()
                .machine_code_length()
                - empty_program_machine_code_length;
            let instruction_count = if opcode == 0x18 {
                // LDDW takes two slots
                INSTRUCTION_COUNT / 2
            } else {
                INSTRUCTION_COUNT
            };
            let machine_code_length_per_instruction =
                machine_code_length as f64 / instruction_count as f64;
            assert!(
                f64::ceil(machine_code_length_per_instruction) as usize
                    <= MAX_MACHINE_CODE_LENGTH_PER_INSTRUCTION
            );
            let insn = ebpf::get_insn_unchecked(&prog, 0);
            let assembly = disassemble_instruction(
                &insn,
                0,
                &cfg_nodes,
                executable.get_function_registry(),
                executable.get_loader(),
                executable.get_sbpf_version(),
            );
            println!("{opcode:02X};{machine_code_length_per_instruction:>7.3};{assembly}");
        }
    }
}

/// Measures the machine code of every instruction individually (via the pc section), in
/// programs which are long enough for all instruction meter deltas, jump and call targets and
/// memory offsets to be blinded, which the average based estimate above does not reach.
#[test]
fn test_code_length_worst_case() {
    const INSTRUCTION_COUNT: usize = 1024;
    const FAR_FUNCTION: usize = 0x300;
    let create_executable = |config: Config, program: &[u8]| {
        let sbpf_version = *config.enabled_sbpf_versions.end();
        let mut loader = BuiltinProgram::new_loader(config);
        test_syscalls::SyscallGatherBytes::register(&mut loader, "gather_bytes").unwrap();
        let mut function_registry = FunctionRegistry::default();
        function_registry
            .register_function(8, *b"function_foo", 8)
            .unwrap();
        function_registry
            .register_function(FAR_FUNCTION as u32, *b"function_far", FAR_FUNCTION)
            .unwrap();
        Executable::<TestContextObject>::from_text_bytes(
            program,
            Arc::new(loader),
            sbpf_version,
            function_registry,
        )
        .unwrap()
    };
    let mut overall_max = (0usize, 0u8, SBPFVersion::V0);
    let mut call_max = overall_max;
    for max_call_depth in [64, 1000] {
        for &sbpf_version in SBPFVersion::ALL {
            let config = Config {
                noop_instruction_rate: 0,
                instruction_meter_checkpoint_distance: 1 << 30,
                max_call_depth,
                enabled_sbpf_versions: sbpf_version..=sbpf_version,
                ..Config::default()
            };
            assert!(config.sanitize_user_provided_values);
            let empty_program_machine_code_length = {
                let executable = create_executable(config.clone(), &[]);
                executable.jit_compile().unwrap();
                let compiled = executable.get_compiled_program().unwrap();
                compiled.machine_code_length()
            };
            // (opcode, registers, offset, immediate), `None` varies with the pc
            let mut variants: Vec<(u8, u8, Option<u16>, Option<u32>)> = Vec::new();
            for opcode in 0x00..=0xFFu8 {
                match opcode {
                    0x85 => {
                        // Internal calls to a near and a far function, external call
                        for registers in [0x00, 0x10] {
                            variants.push((opcode, registers, Some(0), Some(8)));
                            variants.push((opcode, registers, Some(0), Some(FAR_FUNCTION as u32)));
                            variants.push((opcode, registers, Some(0), None));
                            variants.push((opcode, registers, Some(0), Some(0x91020CDD)));
                        }
                    }
                    0x8D => {
                        variants.push((opcode, 0x88, Some(0), Some(0)));
                        variants.push((opcode, 0x88, Some(0), Some(8)));
                    }
                    0xD4 | 0xDC => variants.push((opcode, 0x88, None, Some(16))),
                    // Only the calls depend on the maximum call depth
                    _ if max_call_depth != 64 => {}
                    _ => {
                        for registers in [0x88, 0xAA, 0x8A, 0xA8, 0x00, 0x49] {
                            for immediate in [0x11223344, 0x91223344] {
                                // Jumps to pc 8, small, blinded and frame slot memory offsets
                                for offset in
                                    [None, Some(0x1234), Some(0xF234), Some(0xFFF0), Some(8)]
                                {
                                    if offset.is_some() && matches!(opcode & 7, 5 | 6) {
                                        // Jump targets must be inside of the program
                                        continue;
                                    }
                                    variants.push((opcode, registers, offset, Some(immediate)));
                                }
                            }
                        }
                    }
                }
            }
            for (opcode, registers, offset, immediate) in variants {
                let mut prog = vec![0; ebpf::INSN_SIZE * INSTRUCTION_COUNT];
                for pc in 0..INSTRUCTION_COUNT {
                    prog[pc * ebpf::INSN_SIZE] = opcode;
                    prog[pc * ebpf::INSN_SIZE + 1] = registers;
                    let offset = offset.unwrap_or_else(|| 7_u16.wrapping_sub(pc as u16));
                    LittleEndian::write_u16(&mut prog[pc * ebpf::INSN_SIZE + 2..], offset);
                    // Relative call to FAR_FUNCTION
                    let immediate = immediate
                        .unwrap_or_else(|| (FAR_FUNCTION as u32).wrapping_sub(pc as u32 + 1));
                    LittleEndian::write_u32(&mut prog[pc * ebpf::INSN_SIZE + 4..], immediate);
                }
                let executable = create_executable(config.clone(), &prog);
                if let Err(err) = executable.jit_compile() {
                    assert!(matches!(err, EbpfError::UnsupportedInstruction));
                    continue;
                }
                let compiled = executable.get_compiled_program().unwrap();
                // The second halves of lddw instructions point to a subroutine in front of the program
                let mut offsets: Vec<usize> = Vec::new();
                for offset in compiled.pc_section().iter() {
                    let offset = (*offset & i32::MAX as u32) as usize;
                    if offsets.last().is_none_or(|last| offset >= *last) {
                        offsets.push(offset);
                    }
                }
                let inline_lengths = offsets
                    .windows(2)
                    .map(|pair| pair[1] - pair[0])
                    .collect::<Vec<_>>();
                let max_inline = *inline_lengths.iter().max().unwrap();
                // Everything else: The last instruction, the bumper behind it, the entry
                // trampoline and the out of line parts of the memory accesses, which are all
                // the same in a program of blinded offsets.
                let total = compiled.machine_code_length() - empty_program_machine_code_length;
                let rest = total - inline_lengths.iter().sum::<usize>();
                let out_of_line = rest
                    .saturating_sub(max_inline)
                    .div_ceil(inline_lengths.len() + 1);
                let worst_case = max_inline + out_of_line;
                if matches!(opcode, 0x85 | 0x8D | 0x95 | 0x9D) && worst_case > call_max.0 {
                    call_max = (worst_case, opcode, sbpf_version);
                }
                if worst_case > overall_max.0 {
                    overall_max = (worst_case, opcode, sbpf_version);
                    println!(
                        "max_call_depth={max_call_depth} {sbpf_version:?} opcode={opcode:02X} registers={registers:02X} offset={offset:X?} immediate={immediate:X?}: inline {max_inline} + out of line {out_of_line} = {worst_case}"
                    );
                }
                assert!(
                    worst_case <= MAX_MACHINE_CODE_LENGTH_PER_INSTRUCTION,
                    "{:?} opcode={:02X} registers={:02X} offset={:X?} immediate={:X?}: inline {} + out of line {}",
                    sbpf_version, opcode, registers, offset, immediate, max_inline, out_of_line
                );
            }
        }
    }
    println!("worst case machine code length per instruction: {overall_max:?}");
    println!("worst case machine code length per call or exit instruction: {call_max:?}");
}
