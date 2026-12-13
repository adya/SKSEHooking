#pragma once

#include "Utils.h"
#include "Hooking.h"

/// A patch that writes whatever it needs at its address itself, e.g. raw bytes.
///
/// static void patch(std::uintptr_t address);
template <typename Patch>
concept manual_patch = relocated<Patch> && requires(std::uintptr_t address) {
	{
		Patch::patch(address)
	};
};

/// A patch that only describes the code to run instead of the instruction at its address.
///
/// struct Code : Xbyak::CodeGenerator
/// {
///     explicit Code(std::uintptr_t address);
/// };
template <typename Patch>
concept code_generating_patch = relocated<Patch> &&
	requires { requires std::constructible_from<typename Patch::Code, std::uintptr_t>; } &&
	requires(SKSE::Trampoline& trampoline, typename Patch::Code& code) { trampoline.allocate(code); };

/// A code_generating_patch that declares func, to call what the replaced instruction called.
/// The instruction at the address must be a call or jmp, and func gets its target before Code is constructed:
/// static inline std::uintptr_t func;
template <typename Patch>
concept chained_code_generating_patch = code_generating_patch<Patch> && chain_hook<Patch>;

/// Fundamental concept for a code patch.
/// A patch decalres how the target address should be patched, using either code generator or raw bytes.
template <typename Patch>
concept code_patch = manual_patch<Patch> || code_generating_patch<Patch>;

/// Declraing a pre_patch function allows Patch to receive a call before the main patch will be installed.
template <typename Patch>
concept pre_patch = requires {
	{
		Patch::pre_patch()
	};
};

/// Declraing a post_patch function allows Patch to receive a call immediately after the main patch will be installed.
template <typename Patch>
concept post_patch = requires {
	{
		Patch::post_patch()
	};
};

namespace stl
{
	namespace details
	{
		/// Writes a jmp at the address to a copy of the patch's Code.
		template <code_generating_patch Patch>
		void write_code(std::uintptr_t address)
		{
			if constexpr (chained_code_generating_patch<Patch>) {
				const auto opcode = ::details::read_opcode(address);
				if (opcode != ::details::kCall && opcode != ::details::kJmp) {
					report_and_fail("Invalid patch location: func requires a call or jmp instruction"sv);
				}
				set_func<Patch>(::details::read_target<5>(address));
			}

			typename Patch::Code code{ address };

			auto& trampoline = SKSE::GetTrampoline();
			trampoline.write_branch<5>(address, trampoline.allocate(code));
		}

		/// Applies the patch to its target.
		template <code_patch Patch>
		void apply_patch()
		{
			const auto address = resolve_address<Patch>();

			// A VariantSignature may have no pattern for the running game.
			if constexpr (!offsetted<Patch>) {
				if (!has_signature<Patch>()) {
					report_and_fail("Invalid patch: a patch at the start of a function requires a signature for the running game"sv);
				}
			}

			if constexpr (signature_hook<Patch>) {
				verify_signature<Patch>(address);
			}

			if constexpr (pre_patch<Patch>) {
				Patch::pre_patch();
			}

			if constexpr (code_generating_patch<Patch>) {
				static_assert(!manual_patch<Patch>, "A patch declares either patch or Code, but not both.");
				write_code<Patch>(address);
			} else {
				Patch::patch(address);
			}

			if constexpr (post_patch<Patch>) {
				Patch::post_patch();
			}
		}
	}

	/// Installs given patch, unless its version, runtime or should_install rule it out.
	///
	/// Note, a patch that takes a hook_installer is only created here, and gets installed whenever it calls it.
	template <code_patch Patch>
	void install_patch()
	{
		static_assert(!hook<Patch>, "A patch has no thunk, use install_hook for hooks.");
		static_assert(!pre_hook<Patch> && !post_hook<Patch>, "A patch uses pre_patch and post_patch.");
		static_assert(offsetted<Patch> || signature_hook<Patch>, "A patch at the start of a function requires a signature.");

		details::install<Patch, &details::apply_patch<Patch>>();
	}
}
