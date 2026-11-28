#pragma once

#include "REL/Pattern.h"
#include "SKSE/SKSE.h"

#define ByteAt(addr) *reinterpret_cast<std::uint8_t*>(addr)

/// Fixed-size compile-time string used to declare a hook's byte signature, e.g.:
/// static inline constexpr Signature signature{ "48 8B 05 ?? ?? ?? ?? 48 63 C9" };
template <typename CharT, std::size_t N>
using Signature = SKSE::stl::nttp::string<CharT, N>;

namespace details
{
	/// Verifies bytes at the address against the pattern. On mismatch logs expected and actual bytes before failing.
	template <Signature Pattern>
	void match_signature_or_fail(std::uintptr_t address)
	{
		constexpr auto matcher = REL::make_pattern<Pattern>();

		if (!matcher.match(address)) {
			static constexpr std::string_view expected{ Pattern.data(), Pattern.size() };
			constexpr auto                    length = (expected.size() + 1) / 3;  // every byte is written as "XX "

			const auto  code = reinterpret_cast<const std::uint8_t*>(address);
			std::string actual;
			for (std::size_t i = 0; i < length; ++i) {
				actual += std::format("{:02X} ", code[i]);
			}

			SKSE::log::critical("Expected bytes: {}", expected);
			SKSE::log::critical("Actual bytes:   {}", actual);
		}

		matcher.match_or_fail(address);
	}
}

/// A set of fixed-size compile-time strings used to declare a hook's byte signature for multiple runtimes, e.g.:
/// static inline constexpr VariantSignature<"48 8B 05 ?? ?? ?? ??", "4C 8B 05 ?? ?? ?? ??"> signature;
template <Signature SE, Signature AE = Signature<char, 0>{ "" }, Signature VR = Signature<char, 0>{ "" }>
struct VariantSignature
{
	static void match_or_fail(std::uintptr_t address)
	{
		switch (REL::Module::GetRuntime()) {
		case REL::Module::Runtime::SE:
			if constexpr (!SE.empty()) {
				details::match_signature_or_fail<SE>(address);
			}
			return;
		case REL::Module::Runtime::AE:
			if constexpr (!AE.empty()) {
				details::match_signature_or_fail<AE>(address);
			}
			return;
		case REL::Module::Runtime::VR:
			if constexpr (!VR.empty()) {
				details::match_signature_or_fail<VR>(address);
			}
			return;
		}
	}
};

/// A vtable slot index that differs between runtimes, e.g.:
/// static inline constexpr VariantIndex index{ 0xB7, 0xB7, 0xB8 };  // SE, AE, VR
struct VariantIndex
{
	constexpr VariantIndex(std::size_t seIndex, std::size_t aeIndex, std::size_t vrIndex) noexcept :
		_se(seIndex), _ae(aeIndex), _vr(vrIndex) {}

	constexpr VariantIndex(std::size_t seIndex, std::size_t aeIndex) noexcept :
		VariantIndex(seIndex, aeIndex, seIndex) {}

	[[nodiscard]] std::size_t value() const
	{
		switch (REL::Module::GetRuntime()) {
		case REL::Module::Runtime::SE:
			return _se;
		case REL::Module::Runtime::VR:
			return _vr;
		default:
			return _ae;
		}
	}

	[[nodiscard]] operator std::size_t() const { return value(); }

private:
	std::size_t _se;
	std::size_t _ae;
	std::size_t _vr;
};

/// Declraing a pre_hook function allows Hook to receive a call before the main hook will be installed.
template <typename Hook>
concept pre_hook = requires {
	{
		Hook::pre_hook()
	};
};

/// Declraing a post_hook function allows Hook to receive a call immediately after the main hook will be installed.
template <typename Hook>
concept post_hook = requires {
	{
		Hook::post_hook()
	};
};

/// Fundamental concept for a hook.
/// A hook must have a static thunk function that will be written to a trampoline.
template <typename Hook>
concept hook = requires {
	{
		Hook::thunk
	};
} || requires {
	typename Hook::Proxy;
	{
		Hook::Proxy::thunk
	};
};

/// Optionally Hook can define a static member named func that will contain the original function to chain the call.
/// static inline REL::Relocation<decltype(thunk)> func;
template <typename Hook>
concept chain_hook = requires {
	{
		Hook::func
	};
};

/// A hook that can be verified with a signature - space-separated hex byte pattern at installation time.
/// This confirms that the hook is being installed at the intended address and that the target region of code has not changed.
template <typename Hook>
concept signature_hook = requires {
	{
		REL::make_pattern<Hook::signature>()
	};
} || requires(std::uintptr_t address) {
	{
		Hook::signature.match_or_fail(address)
	};
};

/// A hook that proxies it's call to another hook.
/// The Hook should define a nested type alias 'Proxy' that points to the hook type to proxy to.
template <typename Hook>
concept proxy_hook = requires {
	typename Hook::Proxy;
	requires hook<typename Hook::Proxy>;
};

/// Basic Hook that writes a call (write_call<5>) instruction to a thunk.
/// This also supports writing to lea instructions, which store function addresses.
template <typename Hook>
concept call_hook = hook<Hook> && requires {
	requires std::constructible_from<REL::Relocation<std::uintptr_t>, decltype(Hook::relocation), decltype(Hook::offset)>;
};

/// A type that has a vtable to hook into.
/// vtable_hook can only be used with Targets that have a vtable.
template <typename Target>
concept has_vtable = requires {
	{
		Target::VTABLE
	};
};

/// Defines required fields for a valid vtable hook.
/// The `index` can be a plain std::size_t or a VariantIndex when the slot differs between runtimes.
/// Note that providing a custom vtable index is optional, if ommited `0`th table will be used by default.
template <typename Hook>
concept vtable_hook = hook<Hook> && requires {
	{
		Hook::index
	} -> std::convertible_to<std::size_t>;
	requires(has_vtable<typename Hook::Target>);
};

/// Allows to provide a custom vtable index for a vtable hook.
/// Note that providing a custom vtable index is optional, if ommited `0`th table will be used by default.
template <typename Hook>
concept custom_vtable_index = requires {
	{
		Hook::vtable
	} -> std::convertible_to<std::size_t>;
};

/// Declaring min_version restricts a hook to runtimes at or above the given REL::Version.
/// static inline constexpr REL::Version min_version{ SKSE::RUNTIME_SSE_1_6_640 };
template <typename Hook>
concept min_versioned_hook = requires {
	{
		Hook::min_version
	} -> std::convertible_to<REL::Version>;
};

/// Declaring max_version restricts a hook to runtimes at or below the given REL::Version.
/// static inline constexpr REL::Version max_version{ SKSE::RUNTIME_SSE_1_6_1130 };
template <typename Hook>
concept max_versioned_hook = requires {
	{
		Hook::max_version
	} -> std::convertible_to<REL::Version>;
};

/// Declaring exact_versions restricts a hook to only the listed runtimes.
/// Can be any range of REL::Version (e.g. std::array), so it composes with min_version/max_version if both are present.
/// static inline constexpr std::array exact_versions{ SKSE::RUNTIME_SSE_1_6_640, SKSE::RUNTIME_SSE_1_6_1170 };
template <typename Hook>
concept exact_versioned_hook = requires {
	{
		Hook::exact_versions
	} -> std::ranges::range;
	requires std::convertible_to<std::ranges::range_value_t<decltype(Hook::exact_versions)>, REL::Version>;
};

/// A hook that only installs on runtimes matching its declared version constraints.
/// Combine any subset of min_version, max_version and exact_versions; all declared constraints must be satisfied.
template <typename Hook>
concept versioned_hook = min_versioned_hook<Hook> || max_versioned_hook<Hook> || exact_versioned_hook<Hook>;

namespace REL
{
	/// Combines runtimes into a mask, e.g. for a runtime_hook that targets several runtimes.
	[[nodiscard]] constexpr Module::Runtime operator|(Module::Runtime lhs, Module::Runtime rhs) noexcept
	{
		return static_cast<Module::Runtime>(std::to_underlying(lhs) | std::to_underlying(rhs));
	}
}

/// Declaring runtime restricts a hook to the given REL::Module::Runtime (SE, AE or VR), or a combination of them.
/// static inline constexpr REL::Module::Runtime runtime{ REL::Module::Runtime::AE };
/// static inline constexpr REL::Module::Runtime runtime{ REL::Module::Runtime::SE | REL::Module::Runtime::AE };
template <typename Hook>
concept runtime_hook = requires {
	{
		Hook::runtime
	} -> std::convertible_to<REL::Module::Runtime>;
};

/// A hook that only installs when its own condition holds, e.g. because it supports a mod that might not be present.
/// install_hook silently skips a hook whose should_install returns false.
///
/// static bool should_install();
template <typename Hook>
concept conditional_hook = requires {
	{
		Hook::should_install()
	} -> std::convertible_to<bool>;
};

/// Installs a delayed_hook. Only the first call has an effect.
using hook_installer = void (*)();

/// A hook that decides itself when it gets installed, e.g. because its target is only known once the game creates it.
/// install_hook creates a single instance of the Hook, which lives until the game exits, and passes it the installer.
/// Version and runtime constraints, as well as should_install, are checked before the instance is created,
/// everything else happens when it's installed.
///
/// explicit Hook(hook_installer install);
template <typename Hook>
concept delayed_hook = std::constructible_from<Hook, hook_installer>;

namespace stl
{
	using namespace SKSE::stl;

	namespace details
	{
		// Optional properties of a hook.
		template <vtable_hook Hook>
		constexpr std::size_t get_vtable()
		{
			if constexpr (custom_vtable_index<Hook>) {
				return Hook::vtable;  // Use the vtable if it exists
			} else {
				return 0;  // Default to 0 if vtable doesn't exist
			}
		}

		template <typename Hook>
		constexpr void set_func(std::uintptr_t func)
		{
			if constexpr (chain_hook<Hook>) {
				Hook::func = func;
			}
		}

		template <signature_hook Hook>
		void verify_signature(std::uintptr_t address)
		{
			if constexpr (requires { Hook::signature.match_or_fail(address); }) {
				Hook::signature.match_or_fail(address);
			} else {
				::details::match_signature_or_fail<Hook::signature>(address);
			}
		}

		template <hook Hook>
		bool is_hook_enabled()
		{
			if constexpr (runtime_hook<Hook>) {
				if ((std::to_underlying(REL::Module::GetRuntime()) & std::to_underlying(Hook::runtime)) == 0) {
					return false;
				}
			}

			if constexpr (versioned_hook<Hook>) {
				const auto version = REL::Module::get().version();

				if constexpr (min_versioned_hook<Hook>) {
					if (version < Hook::min_version) {
						return false;
					}
				}
				if constexpr (max_versioned_hook<Hook>) {
					if (version > Hook::max_version) {
						return false;
					}
				}
				if constexpr (exact_versioned_hook<Hook>) {
					if (std::ranges::find(Hook::exact_versions, version) == std::ranges::end(Hook::exact_versions)) {
						return false;
					}
				}
			}

			if constexpr (conditional_hook<Hook>) {
				if (!Hook::should_install()) {
					return false;
				}
			}

			return true;
		}
	}

	// Right now we only use write_call<5>, so not much to worry about. The info below is just for reference.
	//
	// write_branch writes a jump instruction at the target,
	// write_call writes a call instruction at the target,
	// <5> allocates 14 bytes to do a absolute jump<SkyrimSE.exe->Tramoline Memory->AmazingPlugin.dll>,
	// <6> just allocates a 8 bytes(64 - bit value) that holds the address that'll go to<SkyirmSE.exe->[Trampoline Memory] -> AmazingPlugin.dll>

	template <hook Hook>
	void write_call(std::uintptr_t a_src)
	{
		auto& trampoline = SKSE::GetTrampoline();

		if constexpr (proxy_hook<Hook>) {
			details::set_func<Hook>(trampoline.write_call<5>(a_src, Hook::Proxy::thunk));
		} else {
			details::set_func<Hook>(trampoline.write_call<5>(a_src, Hook::thunk));
		}
	}

	template <has_vtable F, vtable_hook Hook>
	void write_vfunc()
	{
		REL::Relocation<std::uintptr_t> vtbl{ F::VTABLE[details::get_vtable<Hook>()] };
		if constexpr (proxy_hook<Hook>) {
			details::set_func<Hook>(vtbl.write_vfunc(static_cast<std::size_t>(Hook::index), Hook::Proxy::thunk));
		} else {
			details::set_func<Hook>(vtbl.write_vfunc(static_cast<std::size_t>(Hook::index), Hook::thunk));
		}
	}

	template <vtable_hook Hook>
	void write_vfunc()
	{
		write_vfunc<typename Hook::Target, Hook>();
	}

	template <call_hook Hook>
	void write_call()
	{
		const REL::Relocation<std::uintptr_t> rel{ Hook::relocation, Hook::offset };
		std::uintptr_t                        sourceAddress = rel.address();

		auto byteAddress = sourceAddress;
		auto opcode = ByteAt(byteAddress);

		if (opcode == 0xE8) {  // CALL instruction
			write_call<Hook>(sourceAddress);
		} else {
			auto                   leaSize = 7;
			constexpr std::uint8_t rexw = 0x48;
			if ((opcode & rexw) != rexw) {  // REX.W Must be present for a valid 64-bit address replacement.
				stl::report_and_fail("Invalid hook location, lea instruction must use 64-bit register (first byte should be between 0x48 and 04F)"sv);
			}
			opcode = ByteAt(++byteAddress);

			if (opcode == 0x8D) {                  // LEA instruction
				auto op1 = ByteAt(++byteAddress);  // Get first operand byte.
				auto opAddress = byteAddress;
				// Store original displacement
				std::int32_t disp = 0;
				for (std::uint8_t i = 0; i < 4; ++i) {
					disp |= ByteAt(++byteAddress) << (i * 8);
				}

				assert(disp != 0);
				// write CALL on top of LEA
				// This will fill new displacement
				// 8D MM XX XX XX XX -> 8D E8 YY YY YY YY (where MM is the operand #1, XX is the old func, and YY is the new func)
				write_call<Hook>(opAddress);

				// Restore operand byte
				// Since we overwrote first operand of lea we need to write it back
				// 8D E8 YY YY YY YY -> 8D MM YY YY YY YY
				REL::safe_write(opAddress, op1);

				// Find original function and store it in the hook's func.
				details::set_func<Hook>(sourceAddress + leaSize + disp);
			} else {
				stl::report_and_fail("Invalid hook location, write_thunk can only be used for call or lea instructions"sv);
			}
		}
	}

	namespace details
	{
		/// Writes the hook to its target.
		template <hook Hook>
		void apply_hook()
		{
			if constexpr (call_hook<Hook> && signature_hook<Hook>) {
				const REL::Relocation<std::uintptr_t> rel{ Hook::relocation, Hook::offset };
				details::verify_signature<Hook>(rel.address());
			}

			if constexpr (pre_hook<Hook>) {
				Hook::pre_hook();
			}

			if constexpr (call_hook<Hook>) {
				stl::write_call<Hook>();
			} else if constexpr (vtable_hook<Hook>) {
				static_assert(!signature_hook<Hook>, "signature verification is only supported for call_hook.");
				stl::write_vfunc<Hook>();
			} else {
				static_assert(false, "Unsupported hook type. Hook must target either call, lea or vtable");
			}

			if constexpr (post_hook<Hook>) {
				Hook::post_hook();
			}
		}

		template <hook Hook>
		void install_once()
		{
			static std::once_flag installed;
			std::call_once(installed, &apply_hook<Hook>);
		}
	}

	/// Installs given hook.
	///
	/// Note, a delayed_hook is only created here, and gets installed whenever it calls its installer.
	template <hook Hook>
	void install_hook()
	{
		if constexpr (chain_hook<Hook>) {
			using FuncType = decltype(Hook::func);
			if constexpr (proxy_hook<Hook>) {
				using ThunkType = decltype(Hook::Proxy::thunk);
				static_assert(std::is_same_v<REL::Relocation<ThunkType>, FuncType>, "Mismatching type of proxy thunk and func. 'Use static inline REL::Relocation<decltype(Proxy::thunk)> func;' to always match the type.");
			} else {
				using ThunkType = decltype(Hook::thunk);
				static_assert(std::is_same_v<REL::Relocation<ThunkType>, FuncType>, "Mismatching type of thunk and func. 'Use static inline REL::Relocation<decltype(thunk)> func;' to always match the type.");
			}
		}

		if (!details::is_hook_enabled<Hook>()) {
			return;
		}

		if constexpr (delayed_hook<Hook>) {
			static Hook instance{ &details::install_once<Hook> };
		} else {
			details::apply_hook<Hook>();
		}
	}
}

#undef ByteAt
